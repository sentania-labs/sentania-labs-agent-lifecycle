"""Incidents for blocked workers, grouped wakes and scoped inspection.

Only explicit assignments grant anything. The caller is authenticated by an
injected trusted broker; without one every request is denied. A wake is sent
only through a Core that declares `atomic_send`: in one step with delivery it
refuses (NotStarted) a recipient whose process differs, that has a draft, or
that is not resting. HcCore does not, so real delivery is off.
Terminal content is never read and no prompt is ever answered.
"""

import datetime
import uuid

from .herdr import CoreError, CoreUnavailable, NotStarted
from .state import StateError

DOCUMENT = "supervision.json"
PROGRESS = "progress.json"

# Proposed bounds, in seconds.
DEFERRED_DEADLINE = 300.0
UNCERTAIN_DEADLINE = 60.0
PICKUP_DEADLINE = 120.0
CHECK_INTERVAL = 600.0

RESTING = ("idle", "done")
DELIVERY = ("pending", "uncertain", "sent", "acknowledged")
INCIDENT = {
    "id",
    "delivery",
    "deadline",
    "overdue",  # the current deadline has passed
    "escalation",  # history: None, or {"at", "roles", "published"}
    "worker_address",
    "worker_process",
}


class Denied(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Supervisor:
    """Mixed into Manager, which provides the store, core, roles and clock."""

    routed = None  # IncidentRouting, when a router is in this process

    def assign(self, owner, worker):
        """Trusted operator assignment."""
        from .manager import UsageError

        if owner not in self.roles or worker not in self.roles or owner == worker:
            raise UsageError("owner and worker must be two configured roles")

        def operation():
            data = self._supervision()
            incident = data["incidents"].get(worker)
            if incident and data["assignments"].get(worker) != owner:
                self._publish_escalations(data)
                incident.update(
                    delivery="pending",
                    overdue=False,
                    escalation=None,
                    deadline=self.clock() + DEFERRED_DEADLINE,
                )
            data["assignments"][worker] = owner
            self._save_supervision(data)

        self._locked(operation)

    def inspect(self, caller, role):
        """Fixed metadata only."""
        answer = {}

        def operation():
            owner, data = self._authorize(caller, role)
            incident = data["incidents"].get(role)
            overdue = bool(incident and incident["overdue"])
            answer.update(
                role=role,
                incident_id=incident and incident["id"],
                delivery=incident and incident["delivery"],
                next_check=None if not incident or overdue else incident["deadline"],
                next_party="operator" if overdue else owner if incident else "unknown",
                escalated=bool(incident and incident["escalation"]),
                worker_generation=self._generation(role, incident),
            )

        self._locked(operation)
        return answer

    def acknowledge(self, caller, role, incident_id):
        def operation():
            _, data = self._authorize(caller, role)
            incident = self._current(data, role, incident_id)
            if incident["delivery"] == "pending":
                raise Denied("not-delivered")
            if self.routed and not self.routed.may_pick_up(incident_id):
                raise Denied("identity-changed")
            if incident["delivery"] != "acknowledged":
                incident["delivery"] = "acknowledged"
                incident["overdue"] = False  # escalation history stays
                incident["deadline"] = self.clock() + CHECK_INTERVAL
                self._save_supervision(data)

        self._locked(operation)

    def complete(self, caller, role, incident_id, evidence):
        def operation():
            owner, data = self._authorize(caller, role)
            self._current(data, role, incident_id)
            if not evidence:
                raise Denied("missing-evidence")
            if not (self.verify_evidence and self.verify_evidence(role, incident_id, evidence)):
                raise Denied("unverified-evidence")
            # Before the incident is dropped, so that a crash here can be retried.
            if self.routed and not self.dry_run:
                self.routed.settle(incident_id, owner, resolved=True)
            self._publish_escalations(data)
            del data["incidents"][role]
            self._save_supervision(data)

        self._locked(operation)

    # Authority

    def _authorize(self, caller, role):
        owner, terminals = self._caller(caller)
        data = self._supervision()
        assigned = data["assignments"].get(role)
        if assigned is None:
            raise Denied("unassigned")
        if assigned != owner:
            raise Denied("not-owner")
        self._check_worker(role, data["incidents"].get(role), terminals)
        return owner, data

    def _check_worker(self, role, incident, terminals):
        """Refuse a different process now sitting at the worker's address."""
        if incident:
            address, process = incident["worker_address"], incident["worker_process"]
        else:
            launch = self.state["roles"].get(role, {}).get("launch") or {}
            address, process = launch.get("address"), launch.get("process")
        for terminal in terminals:
            if terminal.state != "live" or not address or terminal.address != address:
                continue
            try:
                info = self.procs.inspect(terminal.pid) if terminal.pid else None
            except (OSError, ValueError, IndexError):
                info = None
            current = info and {
                "boot": self.procs.boot_id(),
                "pid": terminal.pid,
                "start": info.start,
            }
            if not current or current != process:
                raise Denied("identity-changed")

    def _caller(self, caller):
        """The configured role the broker's caller verifiably is."""
        identity = self.broker.authenticate(caller) if self.broker else None
        if not identity:
            raise Denied("unverified-requester")
        for name, record in self.state["roles"].items():
            launch = record["launch"]
            if name in self.roles and launch and launch["address"] == identity["address"]:
                break
        else:
            raise Denied("unverified-requester")
        process = {key: identity[key] for key in ("boot", "pid", "start")}
        if launch["process"] != process or not self.procs.alive(process):
            raise Denied("identity-changed")
        try:
            terminals = self.core.terminals()
        except CoreUnavailable:
            raise Denied("unverified-requester") from None
        for terminal in terminals:
            if terminal.state == "live" and terminal.address == identity["address"]:
                if not self._verify(self.roles[name], launch, terminal)[0]:
                    return name, terminals
        raise Denied("identity-changed")

    def _current(self, data, role, incident_id):
        incident = data["incidents"].get(role)
        if not incident or incident["id"] != incident_id:
            raise Denied("stale-incident")
        return incident

    def _generation(self, role, incident):
        if not incident or not incident["worker_process"]:
            return "unknown"
        launch = self.state["roles"].get(role, {}).get("launch")
        if launch and launch["process"] == incident["worker_process"]:
            return "current" if self.procs.alive(launch["process"]) else "gone"
        return "changed" if launch and launch["process"] else "gone"

    # Storage

    def _supervision(self):
        data = self.store.read_document(DOCUMENT)
        if data is None:
            return {"assignments": {}, "incidents": {}}
        valid = (
            isinstance(data, dict)
            and set(data) == {"assignments", "incidents"}
            and isinstance(data["assignments"], dict)
            and isinstance(data["incidents"], dict)
            and all(isinstance(v, str) for v in data["assignments"].values())
            and all(
                isinstance(i, dict)
                and set(i) == INCIDENT
                and i["delivery"] in DELIVERY
                and type(i["deadline"]) in (int, float)
                and type(i["overdue"]) is bool
                and (
                    i["escalation"] is None
                    or isinstance(i["escalation"], dict)
                    and set(i["escalation"]) == {"at", "roles", "published"}
                )
                for i in data["incidents"].values()
            )
        )
        if not valid:
            raise StateError("supervision state is corrupt; nothing was changed")
        return data

    def _save_supervision(self, data):
        if not self.dry_run:
            self.store.write_document(DOCUMENT, data)

    # One complete sweep

    def _supervise(self):
        data = self._supervision()
        if data["assignments"]:
            self._open_incidents(data)
            if self.routed:
                self._save_supervision(data)  # the incident exists before it is tied
                self._sync_routing(data)
            self._escalate(data)
            self._save_supervision(data)
            self._deliver(data)
        self._record_progress()

    def _open_incidents(self, data):
        for name, result in self.results.items():
            if result["condition"] not in ("blocked", "error") or name in data["incidents"]:
                continue
            if name not in data["assignments"]:
                continue
            launch = self.state["roles"][name]["launch"]
            data["incidents"][name] = {
                "id": str(uuid.uuid4()),
                "delivery": "pending",
                "deadline": self.clock() + DEFERRED_DEADLINE,
                "overdue": False,
                "escalation": None,
                "worker_address": launch and launch["address"],
                "worker_process": launch and launch["process"],
            }

    def _sync_routing(self, data):
        """Safe to repeat: the router ties each incident once and remembers pickup."""
        for name, incident in data["incidents"].items():
            owner = data["assignments"].get(name)
            self.routed.correlate(name, incident["id"], incident["worker_process"])
            if incident["delivery"] == "acknowledged":
                self.routed.settle(incident["id"], owner)
            elif owner and self.routed.picked_up(incident["id"]) == owner:
                # The wake is answered. The incident itself stays open.
                incident.update(
                    delivery="acknowledged",
                    overdue=False,
                    deadline=self.clock() + CHECK_INTERVAL,
                )

    def _escalate(self, data):
        """One event for everything that became overdue in this sweep."""
        due = sorted(
            name
            for name, incident in data["incidents"].items()
            if not incident["overdue"] and self.clock() >= incident["deadline"]
        )
        first = [name for name in due if not data["incidents"][name]["escalation"]]
        at = round(self.clock(), 3)
        for name in due:
            data["incidents"][name]["overdue"] = True
        for name in first:
            data["incidents"][name]["escalation"] = {
                "at": at,
                "roles": ",".join(first),
                "published": False,
            }
        self._publish_escalations(data)

    def _publish_escalations(self, data):
        """Get each recorded escalation into lifecycle events exactly once.

        Order: incident record, then lifecycle state, then the published mark.
        A crash between any two is repaired by the next call.
        """
        waiting = [
            incident["escalation"]
            for incident in data["incidents"].values()
            if incident["escalation"] and not incident["escalation"]["published"]
        ]
        if not waiting or self.dry_run:
            return
        self._save_supervision(data)
        for at, roles in sorted({(e["at"], e["roles"]) for e in waiting}):
            if not any(
                e["kind"] == "escalated" and e["at"] == at and e.get("detail") == roles
                for e in self.state["events"]
            ):
                self._event(None, "escalated", detail=roles, at=at)
        self._save()
        for escalation in waiting:
            escalation["published"] = True
        self._save_supervision(data)

    def _deliver(self, data):
        if getattr(self.core, "atomic_send", False) is not True:
            return
        groups = {}
        for name, incident in sorted(data["incidents"].items()):
            owner = data["assignments"].get(name)
            if owner and incident["delivery"] == "pending" and not incident["overdue"]:
                groups.setdefault(owner, []).append((name, incident))
        for owner, group in groups.items():
            # Only a verified, resting owner may be woken.
            if self.results.get(owner, {}).get("condition") != "running":
                continue
            if self.statuses.get(owner) not in RESTING:
                continue
            record = self.state["roles"][owner]
            process = record["launch"]["process"]
            text = "Blocked workers awaiting you: " + ", ".join(
                f"{name} (incident {incident['id']})" for name, incident in group
            )
            deadlines = [incident["deadline"] for _, incident in group]
            # Durable before sending: a crash here must never replay the wake.
            for _, incident in group:
                incident["delivery"] = "uncertain"
                incident["deadline"] = self.clock() + UNCERTAIN_DEADLINE
            self._save_supervision(data)
            try:
                self.core.send(record["address"], text, dict(process))
            except NotStarted:
                for (_, incident), deadline in zip(group, deadlines):
                    incident.update(delivery="pending", deadline=deadline)
            except CoreError:
                continue
            else:
                for _, incident in group:
                    incident["delivery"] = "sent"
                    incident["deadline"] = self.clock() + PICKUP_DEADLINE
            self._save_supervision(data)

    def _record_progress(self):
        self.sequence += 1
        now = datetime.datetime.fromtimestamp(self.clock(), datetime.timezone.utc)
        self.store.write_document(
            PROGRESS,
            {
                "schema_version": 1,
                "instance_id": self.instance_id,
                "sequence": self.sequence,
                "last_success_utc": now.isoformat().replace("+00:00", "Z"),
            },
        )
