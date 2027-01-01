"""Reconciliation: identity verification, ownership, retry and reporting.

Ownership of an instance is recorded durably before Core is asked to launch it,
and is given up only on evidence that it ended:

  * the verified process is gone, or
  * the host has rebooted since the launch, or
  * Core holds a finished record carrying the launch token and no process was
    ever verified, or
  * the operator says so with `release`.

Missing from an inventory, or time passing, is never evidence.

A manual stop is bound to the role name, seat, directory and harness it was
issued against. While a removed or changed identity still holds a stop or an
instance, nothing new is launched until the operator migrates or releases it,
so no edit of the configuration can walk around a stop.
"""

import os
import random
import time
import uuid
from dataclasses import dataclass

from .adapters import ADAPTERS
from .herdr import CoreError, CoreUnavailable, NotStarted
from .process import Processes, Unsupported
from .supervision import Denied, Supervisor  # noqa: F401 (Denied is public here)

ROLE_LABEL = "role"
SPACE_LABEL = "herdr.space"
TAB_LABEL = "herdr.tab"
INSTANCE_LABEL = "lifecycle.instance"

MAX_EVENTS = 200

# Condition -> what the operator should do. These fixed strings, role names,
# addresses and counters are the only things diagnostics ever contain.
ACTIONS = {
    "running": "none",
    "launching": "none; identity is verified on the next pass",
    "launch-pending": "wait; an unconfirmed launch has not appeared yet",
    "launch-failed": "check hc and the harness; an unknown outcome is held, not retried",
    "stopped": "run start to resume",
    "disabled": "set enabled: true to manage this role",
    "backoff": "wait; retry is scheduled",
    "blocked": "attach to the terminal and answer the prompt yourself",
    "error": "attach to the terminal; the harness reports an error or stall",
    "ambiguous": "inspect the terminals for this role and close or relabel by hand",
    "exhausted": "fix the cause, then run start",
    "uncertain": "confirm no such agent is running, then run release",
    "unobserved": "the process is alive but Core does not list it; inspect Core",
    "stop-pending": "stop is recorded; end the agent by hand, or release once it has ended",
    "occupied": "another role record holds this space and tab; reconcile or release it",
    "orphaned": "restore the role, or end its agent and run release",
    "released": "none; the next pass may launch",
    "release-refused": "the instance is still visible or running; end it first",
    "migration-required": "run migrate OLD NEW --approve, or release the old role",
    "migrated": "the stop was carried over; run start when ready",
    "migrate-refused": "an instance is still owned; end it, reconcile or release first",
    "core-down": "check Herdr Core; nothing was changed",
    "escalated": "a wake was missed or could not be delivered; check the named roles",
}
ATTENTION = frozenset(
    {
        "blocked",
        "error",
        "ambiguous",
        "exhausted",
        "launch-failed",
        "uncertain",
        "unobserved",
        "stop-pending",
        "occupied",
        "orphaned",
        "release-refused",
        "migration-required",
        "migrate-refused",
    }
)


class UsageError(Exception):
    pass


@dataclass(frozen=True)
class Policy:
    max_failures: int = 5
    base_delay: float = 5.0
    max_delay: float = 300.0
    healthy_after: float = 300.0
    # Only chooses between "launch-pending" and "uncertain"; frees nothing.
    launch_grace: float = 60.0


def new_record():
    return {
        "manual_stop": False,
        "failures": 0,
        "next_retry_at": 0,
        "launch": None,
        "conversation": None,
        "condition": None,
        "detail": None,
        "address": None,
        "bound": None,
        "updated_at": 0,
    }


def _seat(space, tab):
    return space.lower(), tab.lower()


def _binding(role):
    return {"space": role.space, "tab": role.tab, "cwd": role.cwd, "harness": role.harness}


class Manager(Supervisor):
    def __init__(
        self,
        roles,
        store,
        core,
        procs=None,
        policy=Policy(),
        clock=time.time,
        jitter=random.random,
        dry_run=False,
        broker=None,
        verify_evidence=None,
        routed=None,
    ):
        self.routed = routed
        self.broker = broker
        self.verify_evidence = verify_evidence
        self.instance_id = str(uuid.uuid4())
        self.sequence = 0
        self.statuses = {}
        self.roles = roles
        self.store = store
        self.core = core
        self.procs = procs or Processes()
        self.policy = policy
        self.clock = clock
        self.jitter = jitter
        self.dry_run = dry_run

    # Operations

    def reconcile(self, only=None):
        def operation():
            # Only a complete, successful, real sweep supervises or counts.
            if self._pass(only) and not only and not self.dry_run:
                self._supervise()

        return self._locked(operation)

    def start(self, name, new_conversation=False):
        role = self.roles[name]
        if new_conversation and role.conversation:
            raise UsageError("this role pins its conversation; edit the configuration")

        def operation():
            record = self._record(name)
            if not role.enabled:
                self._report(name, record, "disabled")
                return
            # A stop issued against another identity is not this start's to clear.
            if self._moved(name, record):
                self._report(name, record, "migration-required")
                return
            record.update(manual_stop=False, bound=None, failures=0, next_retry_at=0)
            if new_conversation:
                record["conversation"] = None
            self._event(name, "operator-start")
            self._save()
            self._pass(name)

        return self._locked(operation)

    def stop(self, name):
        role = self.roles[name]

        def operation():
            record = self._record(name)
            # Repeating a stop must not quietly rebind it to an edited identity.
            if not record["manual_stop"]:
                record["bound"] = _binding(role)
            record["manual_stop"] = True
            self._event(name, "operator-stop")
            # Persist the intent before touching anything that could fail.
            self._save()
            self._pass(name)

        return self._locked(operation)

    def release(self, name):
        """The operator's assertion that an owned instance has ended."""

        def operation():
            record = self.state["roles"].get(name)
            if record is None:
                if name not in self.roles:
                    raise UsageError("unknown role")
                record = self._record(name)
            try:
                terminals = self.core.terminals()
            except CoreUnavailable:
                self.results[name] = {"condition": "core-down", "action": ACTIONS["core-down"]}
                return
            launch = record["launch"]
            if launch:
                visible = any(
                    t.state == "live"
                    and (
                        t.labels.get(INSTANCE_LABEL) == launch["token"]
                        or (launch["conversation"] and launch["conversation"] in t.argv)
                    )
                    for t in terminals
                )
                running = launch["process"] and self.procs.alive(launch["process"]) is not False
                if visible or running:
                    self._report(name, record, "release-refused")
                    return
            record["launch"] = None
            self._event(name, "operator-release")
            self._report(name, record, "released")
            if name not in self.roles:
                del self.state["roles"][name]

        return self._locked(operation)

    def migrate(self, old, new):
        """The operator's approval that `new` takes over what `old` was stopped as."""
        if new not in self.roles:
            raise UsageError("unknown destination role")

        def operation():
            record = self.state["roles"].get(old)
            if record is None or not (record["manual_stop"] or record["launch"]):
                raise UsageError("nothing to migrate from that role")
            if old != new and old in self.roles and not self._moved(old, record):
                raise UsageError("that role is unchanged; use start to clear its stop")
            target = self._record(new)
            if record["launch"] or target["launch"]:
                self._report(new, target, "migrate-refused")
                return
            target["manual_stop"] = target["manual_stop"] or record["manual_stop"]
            target["bound"] = _binding(self.roles[new]) if target["manual_stop"] else None
            target["conversation"] = target["conversation"] or record["conversation"]
            if old != new:
                del self.state["roles"][old]
            self._event(new, "operator-migrate", detail=f"from {old}")
            self._report(new, target, "migrated")

        return self._locked(operation)

    # One pass

    def _locked(self, operation):
        if self.dry_run:
            return self._operate(operation)
        with self.store.lock():
            return self._operate(operation)

    def _operate(self, operation):
        self.state = self.store.load()
        self.events = []
        self.planned = []
        self.results = {}
        self.statuses = {}
        operation()
        self._save()
        return {
            "roles": self.results,
            "events": self.events,
            "planned": self.planned,
            "dry_run": self.dry_run,
        }

    def _save(self):
        if not self.dry_run:
            self.store.save(self.state)

    def _record(self, name):
        return self.state["roles"].setdefault(name, new_record())

    def _pass(self, only):
        names = [only] if only else list(self.roles)
        try:
            terminals = self.core.terminals()
        except CoreUnavailable as error:
            # The message is our own fixed wording, never hc's output.
            if not self.state["core_down"]:
                self._event(None, "core-down", detail=str(error))
            self.state["core_down"] = True
            for name in names:
                self.results[name] = {
                    "condition": "core-down",
                    "action": ACTIONS["core-down"],
                    "detail": str(error),
                }
            return
        if self.state["core_down"]:
            self.state["core_down"] = False
            self._event(None, "core-recovered")
        live = [t for t in terminals if t.state == "live"]
        finished = [t for t in terminals if t.state == "finished"]
        if not only:
            for name in [n for n in self.state["roles"] if n not in self.roles]:
                self._orphan(name, self.state["roles"][name], live, finished)
        for name in names:
            self._reconcile_role(self.roles[name], self._record(name), live, finished)
        return True

    def _reconcile_role(self, role, record, live, finished):
        now = self.clock()
        matches, others = self._identify(role, record, live)
        if others or len(matches) > 1:
            addresses = sorted(t.address for t, _ in matches + others)
            reasons = sorted({reason for _, reason in others}) or ["more than one instance"]
            stopping = record["manual_stop"] and record["launch"]
            self._report(
                role.name,
                record,
                "stop-pending" if stopping else "ambiguous",
                address=",".join(addresses),
                detail="; ".join(reasons),
            )
            return
        if matches:
            self._observe(role, record, matches[0], now)
            return
        self._absent(role, record, finished, now)

    # Identity

    def _identify(self, role, record, live):
        """Split claimants into verified instances and conflicting ones.

        A terminal claims a role by role label, space and tab, launch token or
        conversation id, or by being the same address and process as before. A
        shared directory, or a reused address alone, is not a claim.
        """
        launch = record["launch"]
        conversations = {role.conversation, (record["conversation"] or {}).get("id")}
        if launch:
            conversations.add(launch["conversation"])
        conversations.discard(None)
        matches, others = [], []
        for terminal in live:
            labels = terminal.labels
            claims = (
                labels.get(ROLE_LABEL) == role.name
                or _seat(labels.get(SPACE_LABEL, ""), labels.get(TAB_LABEL, ""))
                == _seat(role.space, role.tab)
                or not conversations.isdisjoint(terminal.argv)
            )
            if launch:
                process = launch["process"]
                claims = (
                    claims
                    or labels.get(INSTANCE_LABEL) == launch["token"]
                    or bool(
                        process
                        and terminal.address == launch["address"]
                        and terminal.pid == process["pid"]
                    )
                )
            if not claims:
                continue
            reason, info = self._verify(role, launch, terminal)
            if reason:
                others.append((terminal, reason))
            else:
                matches.append((terminal, info))
        return matches, others

    def _verify(self, role, launch, terminal):
        """Return (reason it is not ours, None) or (None, process info)."""

        def no(reason):
            return reason, None

        if not launch:
            return no("claims this role but was not launched by this manager")
        labels = terminal.labels
        if labels.get(INSTANCE_LABEL) != launch["token"]:
            return no("launch token differs")
        if labels.get(ROLE_LABEL) != role.name:
            return no("role differs")
        if labels.get(SPACE_LABEL) != role.space or labels.get(TAB_LABEL) != role.tab:
            return no("space or tab differs")
        if not terminal.cwd or os.path.normpath(terminal.cwd) != role.cwd:
            return no("working directory differs")
        adapter = ADAPTERS[role.harness]
        if launch["harness"] != role.harness or (
            terminal.app and terminal.app not in adapter.app_names
        ):
            return no("harness differs")
        arguments = adapter.program_args(terminal.argv)
        if arguments is None:
            return no("foreground process is not the harness")
        expected = adapter.argv(role, launch["conversation"], launch["resume"])[1:]
        if arguments != expected or (
            role.conversation and launch["conversation"] != role.conversation
        ):
            return no("model, sandbox or conversation arguments differ")
        if terminal.pid is None:
            return no("foreground process id is unknown")
        try:
            info = self.procs.inspect(terminal.pid)
        except (OSError, ValueError, IndexError):
            return no("foreground process cannot be inspected")
        if info is None:
            return no("foreground process is not running")
        if info.uid != os.getuid() or info.argv != terminal.argv:
            return no("process does not match what Core reports")
        process = launch["process"]
        if process and (
            (process["pid"], process["start"]) != (terminal.pid, info.start)
            or process["boot"] != self.procs.boot_id()
        ):
            return no("foreground process was replaced")
        return None, info

    def _gone(self, launch, finished):
        """True only on positive evidence that the launched instance ended."""
        if launch["boot"] != self.procs.boot_id():
            return True
        if launch["process"]:
            return self.procs.alive(launch["process"]) is False
        return any(t.labels.get(INSTANCE_LABEL) == launch["token"] for t in finished)

    def _occupant(self, role):
        """Another record that still holds this role's space and tab."""
        seat = _seat(role.space, role.tab)
        for name, record in self.state["roles"].items():
            if name == role.name:
                continue
            launch = record["launch"]
            if launch and _seat(launch["space"], launch["tab"]) == seat:
                return name
        return None

    def _moved(self, name, record):
        """A configured role whose stop was issued against a different identity."""
        return record["manual_stop"] and record["bound"] != _binding(self.roles[name])

    def _unresolved(self):
        """Identities the configuration no longer describes but that still hold something."""
        return sorted(
            name
            for name, record in self.state["roles"].items()
            if (
                self._moved(name, record)
                if name in self.roles
                else record["manual_stop"] or record["launch"]
            )
        )

    # Outcomes

    def _observe(self, role, record, match, now):
        terminal, info = match
        launch = record["launch"]
        launch["address"] = terminal.address
        launch["process"] = {
            "boot": self.procs.boot_id(),
            "pid": terminal.pid,
            "start": info.start,
        }
        if launch["verified_at"] is None:
            launch["verified_at"] = now
        if launch["conversation"]:
            record["conversation"] = {
                "id": launch["conversation"],
                "harness": role.harness,
                "cwd": role.cwd,
            }
        if record["manual_stop"]:
            self._terminate(role.name, record)
            return
        if now - launch["verified_at"] >= self.policy.healthy_after:
            record["failures"] = 0
        self.statuses[role.name] = terminal.status
        # Only explicit harness reports count. Silence or a long turn is not a stall.
        if terminal.status in ("blocked", "error"):
            condition = terminal.status
        elif not role.enabled:
            condition = "disabled"
        else:
            condition = "running"
        self._report(role.name, record, condition, address=terminal.address)

    def _terminate(self, name, record):
        """Signal the verified process. Ownership ends only once it is gone."""
        launch = record["launch"]
        process, address = launch["process"], launch["address"]
        if self.dry_run:
            self.planned.append({"role": name, "do": "terminate", "address": address})
            self._report(name, record, "stop-pending", address=address)
            return
        # Also checks the lock is still ours before anything is signalled.
        self._save()
        try:
            self.procs.terminate(process)
        except (OSError, Unsupported):
            self._report(
                name,
                record,
                "stop-pending",
                address=address,
                detail="process-bound termination is unavailable",
            )
            return
        if self.procs.alive(process) is False:
            record["launch"] = None
            self._report(name, record, "stopped")
        else:
            self._report(name, record, "stop-pending", address=address)

    def _absent(self, role, record, finished, now):
        launch = record["launch"]
        if launch and self._gone(launch, finished):
            record["launch"] = None
            if role.enabled and not record["manual_stop"]:
                record["failures"] += 1
                record["next_retry_at"] = now + self._delay(record["failures"])
                self._event(role.name, "instance-lost", failures=record["failures"])
        elif launch:
            alive = launch["process"] and self.procs.alive(launch["process"])
            if record["manual_stop"]:
                if alive:
                    self._terminate(role.name, record)
                else:
                    self._report(role.name, record, "stop-pending", address=launch["address"])
                return
            if alive:
                condition = "unobserved"
            elif launch["address"] is None and now - launch["launched_at"] < (
                self.policy.launch_grace
            ):
                condition = "launch-pending"
            else:
                condition = "uncertain"
            self._report(role.name, record, condition, address=launch["address"])
            return

        occupant = self._occupant(role)
        unresolved = self._unresolved()
        if record["manual_stop"]:
            moved = self._moved(role.name, record)
            self._report(role.name, record, "migration-required" if moved else "stopped")
        elif not role.enabled:
            self._report(role.name, record, "disabled")
        elif unresolved:
            detail = "unresolved: " + ", ".join(unresolved)
            self._report(role.name, record, "migration-required", detail=detail)
        elif occupant:
            self._report(role.name, record, "occupied", detail=f"held by role {occupant}")
        elif record["failures"] >= self.policy.max_failures:
            self._report(role.name, record, "exhausted")
        elif now < record["next_retry_at"]:
            self._report(role.name, record, "backoff")
        else:
            self._launch(role, record, now)

    def _orphan(self, name, record, live, finished):
        """A record whose role is no longer configured keeps what it holds."""
        launch = record["launch"]
        if launch:
            claimed = any(t.labels.get(INSTANCE_LABEL) == launch["token"] for t in live)
            if not claimed and self._gone(launch, finished):
                record["launch"] = launch = None
            elif (
                record["manual_stop"]
                and launch["process"]
                and self.procs.alive(launch["process"])
            ):
                self._terminate(name, record)
                return
        if launch and record["manual_stop"]:
            self._report(name, record, "stop-pending", address=launch["address"])
        elif launch or record["manual_stop"]:
            self._report(name, record, "orphaned")
        else:
            del self.state["roles"][name]

    def _delay(self, failures):
        """First loss retries at once; then exponential, capped, jittered 50-100%."""
        if failures <= 1:
            return 0
        ceiling = min(self.policy.max_delay, self.policy.base_delay * 2 ** (failures - 2))
        return ceiling * (0.5 + self.jitter() / 2)

    def _launch(self, role, record, now):
        if self.dry_run:
            self.planned.append({"role": role.name, "do": "launch"})
            self._report(role.name, record, "launching")
            return
        adapter = ADAPTERS[role.harness]
        previous = record["conversation"]
        if role.conversation:
            resume, conversation = True, role.conversation
        else:
            resume = bool(
                role.resume == "resume"
                and previous
                and previous["harness"] == role.harness
                and previous["cwd"] == role.cwd
            )
            if resume:
                conversation = previous["id"]
            else:
                record["conversation"] = None
                # Codex picks its own id; only a chosen id is a conversation identity.
                conversation = str(uuid.uuid4()) if role.harness == "claude" else None
        token = str(uuid.uuid4())
        record["launch"] = {
            "token": token,
            "harness": role.harness,
            "conversation": conversation,
            "resume": resume,
            "launched_at": now,
            "verified_at": None,
            "boot": self.procs.boot_id(),
            "space": role.space,
            "tab": role.tab,
            "address": None,
            "process": None,
        }
        # Intent is durable before Core can act on it.
        self._save()
        labels = {
            ROLE_LABEL: role.name,
            SPACE_LABEL: role.space,
            TAB_LABEL: role.tab,
            INSTANCE_LABEL: token,
        }
        try:
            address = self.core.run(
                f"lifecycle-{role.name}-{token[:8]}",
                role.cwd,
                labels,
                adapter.argv(role, conversation, resume),
            )
        except NotStarted:
            record["launch"] = None
            record["failures"] += 1
            record["next_retry_at"] = now + self._delay(record["failures"])
            self._report(role.name, record, "launch-failed")
            return
        except CoreError:
            # The terminal may exist. Keep ownership until there is evidence.
            self._report(role.name, record, "launch-failed")
            return
        record["launch"]["address"] = address
        self._event(role.name, "launched", address=address)
        self._report(role.name, record, "launching", address=address)

    # Reporting

    def _report(self, name, record, condition, address=None, detail=None):
        previous = record["condition"]
        if condition != previous or detail != record["detail"]:
            if condition in ATTENTION:
                self._event(name, condition, address=address, detail=detail)
            elif condition == "running" and (
                previous in ATTENTION or previous == "backoff" or record["failures"]
            ):
                self._event(name, "recovered", address=address)
        record.update(
            condition=condition, detail=detail, address=address, updated_at=self.clock()
        )
        result = {"condition": condition, "action": ACTIONS[condition]}
        if address:
            result["address"] = address
        if detail:
            result["detail"] = detail
        self.results[name] = result

    def _event(self, name, kind, **fields):
        event = {"at": round(self.clock(), 3), "role": name, "kind": kind}
        event.update({key: value for key, value in fields.items() if value is not None})
        if kind in ACTIONS:
            event["action"] = ACTIONS[kind]
        self.events.append(event)
        self.state["events"] = (self.state["events"] + [event])[-MAX_EVENTS:]
