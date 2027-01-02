"""The only scoped way for an authenticated agent to reach the task router.

The trusted host injects everything: the router, each agent's router token, the
teams, who a caller is (`identity`), the evidence verifier and the durable
dispatch store. Callers present a credential and never see a token or the
router. Nothing here registers agents. Python cannot enforce privacy: never hand
the host's router to agent code. Checks and router writes are separate steps:
nothing here is atomic across processes.

    identity.authenticate(credential) -> {"name","boot","pid","start","expires"}
    identity.current(name)            -> {"boot","pid","start"} of the live one
    identity.binding(name)            -> the "binding" authenticate gave, while in force
    identity.guard(name)              -> context manager that holds off a rebinding
    verify(task_id, attempt_id, revision, evidence) -> True if independently checked
    verifier(context, evidence) -> True; the same check, made by the router itself

The router is only ever opened through SupervisedRouter, which needs the
verifier again on every restart. `verify` gates a completion before the router
is asked; the router's own report, with the caller's revision, decides it.

No real transport exists here. Without an injected one, delivery is LocalInbox.
"""

import contextlib
import hashlib
import math
import re
import sqlite3
import threading

from .supervision import Denied

GENERATION = ("boot", "pid", "start")
# The only task states each report is accepted from. Anything else, including
# blocked, held, parked, expired or uncertain, can never be closed.
REPORTS = {
    "ack": ("delivered",),
    "blocked": ("delivered", "acked"),
    "complete": ("acked",),
}
DELIVERED = ("awaiting", "acknowledged")
# What must not move while evidence is being verified.
PINNED = (
    "role",
    "assignee",
    "revision",
    "attempt_id",
    "state",
    "ack_state",
    "authorization",
)

# Router values are shaped or replaced, so no prose reaches an agent.
LABEL = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}\Z")
RETURN_PATH = re.compile(r"[a-z][a-z0-9-]{0,15}:[A-Za-z0-9._/-]{1,80}\Z")
PICKUP = {"none": "await-delivery", "awaiting": "await-pickup", "acknowledged": "await-completion"}
CLOSED = ("complete", "completed", "done", "closed")


def _shaped(value, pattern, otherwise=None):
    if type(value) is int:
        return value
    return value if isinstance(value, str) and pattern.match(value) else otherwise


def _number(value):
    return value if type(value) in (int, float) and math.isfinite(value) else None


def _disposition(result):
    """Only these two mean the router holds the report."""
    if isinstance(result, dict):
        result = result.get("disposition")
    return result if result in ("applied", "duplicate") else None


class _Permit:
    def __init__(self, recheck):
        self.recheck = recheck
        self.reason = None


class SupervisedRouter:
    """A router opened in supervised mode with an evidence verifier, or nothing.

    Off unless `enabled` is True. `factory` is the Router class; by default it is
    imported, and a missing or incompatible one refuses.
    """

    def __init__(self, path, clock, verifier=None, enabled=False, factory=None, **options):
        if enabled is not True:
            raise Denied("routing-disabled")
        if not callable(verifier):
            raise Denied("no-verifier")
        self.__verifier = verifier
        self.__permit = None
        self.__held = threading.Lock()
        try:
            if factory is None:
                from routing import Router as factory
            self.router = factory(
                path, clock, supervised=True, verifier=self.__verify, **options
            )
        except Exception:  # includes a router too old to know these arguments
            raise Denied("routing-unavailable") from None

    @property
    def busy(self):
        return self.__held.locked()

    @contextlib.contextmanager
    def permitting(self, recheck):
        """The verifier answers only inside a broker report, under its authority.

        One report at a time: an overlapping or reentrant one is refused.
        """
        if not self.__held.acquire(blocking=False):
            raise Denied("report-in-progress")
        permit = self.__permit = _Permit(recheck)
        try:
            yield permit
        finally:
            self.__permit = None
            self.__held.release()

    def __verify(self, context, evidence):
        # Runs inside the router's report, so nothing here calls the router.
        permit = self.__permit
        if permit is None:
            return False
        try:
            permit.recheck(context)
            verified = self.__verifier(context, evidence) is True
            permit.recheck(context)  # verification takes time
        except Denied as denial:
            permit.reason = denial.reason
            raise  # like any failure here: the router rolls back, the key survives
        return verified


class DispatchStore:
    """Which process generation each task attempt was handed to."""

    def __init__(self, path):
        self.db = sqlite3.connect(path)
        with self.db:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS dispatch (task TEXT, attempt TEXT,"
                " recipient TEXT, boot TEXT, pid INTEGER, start INTEGER,"
                " PRIMARY KEY (task, attempt))"
            )
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS accepted_scoped (task TEXT, agent TEXT,"
                " generation TEXT, key TEXT, report TEXT,"
                " PRIMARY KEY (task, agent, generation, key))"
            )

    def accepted(self, task, agent, generation, key):
        row = self.db.execute(
            "SELECT report FROM accepted_scoped"
            " WHERE task=? AND agent=? AND generation=? AND key=?",
            (str(task), str(agent), str(generation), str(key)),
        ).fetchone()
        return row and row[0]

    def accept(self, task, agent, generation, key, report):
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO accepted_scoped VALUES (?,?,?,?,?)",
                (str(task), str(agent), str(generation), str(key), report),
            )

    def record(self, task, attempt, recipient, generation):
        """Keep the first binding. True if it is the one asked for."""
        wanted = (recipient, *(generation[key] for key in GENERATION))
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO dispatch VALUES (?,?,?,?,?,?)",
                (str(task), str(attempt), *wanted),
            )
        return self.get(task, attempt) == wanted

    def get(self, task, attempt):
        return self.db.execute(
            "SELECT recipient, boot, pid, start FROM dispatch WHERE task=? AND attempt=?",
            (str(task), str(attempt)),
        ).fetchone()

    def went_to(self, attempt, recipient, generation):
        """Router attempt ids are unique across tasks."""
        return (
            self.db.execute(
                "SELECT 1 FROM dispatch WHERE attempt=? AND recipient=? AND boot=?"
                " AND pid=? AND start=?",
                (str(attempt), recipient, *(generation[key] for key in GENERATION)),
            ).fetchone()
            is not None
        )

    def retire(self, task, attempt):
        with self.db:
            self.db.execute(
                "DELETE FROM dispatch WHERE task=? AND attempt=?", (str(task), str(attempt))
            )

    def close(self):
        self.db.close()


def dispatched_process(identity, dispatches):
    """For CommitmentRouter.process_check: the kernel's answer now against the
    binding persisted at dispatch. After a restart, unbound means no."""

    def check(task_id, attempt_id, recipient):
        current = identity.current(recipient)
        return bool(current) and dispatches.get(task_id, attempt_id) == (
            recipient,
            *(current[key] for key in GENERATION),
        )

    return check


class IncidentRouting:
    """The supervisor's view of the router. Correlation and pickup live in the router."""

    def __init__(self, router, dispatches, registrar):
        self.router = router
        self.dispatches = dispatches
        self.registrar = registrar

    def correlate(self, worker, incident_id, process):
        """Only the one attempt that was dispatched to this exact process."""
        if not process:
            return
        wanted = (worker, *(process[key] for key in GENERATION))
        matches = [
            pair
            for pair in self.router.live_attempts(worker)
            if self.dispatches.get(*pair) == wanted
        ]
        if len(matches) == 1:  # none or several: nothing is guessed
            self.router.correlate_incident(
                incident_id, worker, *matches[0], registrar=self.registrar
            )

    def picked_up(self, incident_id):
        return self.router.incident_picked_up(incident_id)

    def may_pick_up(self, incident_id):
        return self.router.may_pick_up(incident_id)

    def settle(self, incident_id, owner, resolved=False):
        self.router.settle_incident(
            incident_id, owner, resolved, registrar=self.registrar
        )


class _Guard:
    """The only transport the router is ever given."""

    def __init__(self, send):
        self.send = send


class RoutingBroker:
    def __init__(
        self, routing, transport, identity, teams, tokens, verify, clock, dispatches
    ):
        """teams: {role: {"lead": name, "workers": (name, ...)}}."""
        if not isinstance(routing, SupervisedRouter):
            raise Denied("unsupervised")
        if not callable(verify):
            raise Denied("no-verifier")
        self.__routing = routing
        self.__router = routing.router
        self.__transport = transport
        self.__identity = identity
        self.__teams = {
            role: (team["lead"], frozenset(team["workers"])) for role, team in teams.items()
        }
        self.__tokens = dict(tokens)
        self.__verify = verify
        self.__clock = clock
        self.__dispatches = dispatches
        # Agent name -> the authenticated identity that said ready. Memory only: a
        # restarted broker sends nothing to anyone until they say so again.
        self.__ready = {}
        # Agent name -> the attempt that still held it when it said ready.
        self.__deferred = {}

    # Host only

    def pump(self):
        """Deliver what is due and record what is overdue. Never replays itself."""
        # An idle signal from a process no longer vouched for claims nothing.
        for _, workers in self.__teams.values():
            for name in workers:
                if name in self.__tokens and not self.still_ready(name):
                    with contextlib.suppress(Denied):
                        self.__routed("withdraw_idle", self.__tokens[name])
        self.__admit_deferred()
        self.__router.tick(_Guard(self.__dispatch))
        self.__router.sweep()

    def __reservation(self, name):
        """The attempt whose claim or unfinished send holds `name`, or None."""
        attempt = self.__router._agent(name)["reserved_by"]
        if attempt is None:
            return None
        task = self.__router.show(self.__router._attempt(attempt)["task_id"])
        if task["attempt_id"] == attempt and task["state"] in ("claimed", "sending"):
            return attempt
        return None

    def __admit_deferred(self):
        """Apply a ready that arrived while a claim held its agent, once the router
        has moved the task on and left the reservation behind (an uncertain send).
        A reservation the router itself released or replaced needs nothing."""
        for name, attempt in list(self.__deferred.items()):
            if not self.still_ready(name):
                del self.__deferred[name]  # only a fresh ready counts
            elif self.__router._agent(name)["reserved_by"] != attempt:
                del self.__deferred[name]
            elif self.__reservation(name) is None:
                self.__router.set_status(self.__tokens[name], "idle")
                del self.__deferred[name]

    def __dispatch(self, recipient, envelope):
        with self.__identity.guard(recipient):
            return self.__guarded(recipient, envelope)

    def __guarded(self, recipient, envelope):
        from routing import Fenced, NotDelivered

        if envelope.get("type") != "assignment":
            if recipient not in {lead for lead, _ in self.__teams.values()}:
                raise NotDelivered("refused by broker")
            if not self.still_ready(recipient):
                # Fenced: it stays pending and uses no retry.
                raise Fenced("the lead is not ready")
            return self.__transport.send(recipient, envelope)
        task_id, attempt = envelope["task"], envelope["attempt"]
        task = self.__router.show(task_id)
        team = self.__teams.get(envelope["role"])
        current = self.__identity.current(recipient)
        if (
            not team
            or not current
            or task["role"] != envelope["role"]
            or recipient not in team[1]
            or recipient != task["assignee"]
            or attempt != task["attempt_id"]
        ):
            raise NotDelivered("refused by broker")
        if not self.still_ready(recipient):
            raise Fenced("the worker is not ready")
        # Durable before the send, so an uncertain one stays bound.
        if not self.__dispatches.record(task_id, attempt, recipient, current):
            raise NotDelivered("refused by broker")
        try:
            return self.__transport.send(recipient, envelope)
        except NotDelivered:
            self.__dispatches.retire(task_id, attempt)
            raise

    def still_ready(self, name):
        """Host only. The binding that said ready is in force, alive and in lease."""
        seen = self.__ready.get(name)
        if not seen:
            return False
        current = self.__identity.current(name)
        if (
            self.__clock() < seen["expires"]
            and current
            and all(current[key] == seen[key] for key in GENERATION)
            and self.__identity.binding(name) == seen["binding"]
        ):
            return True
        self.__ready.pop(name, None)  # only a fresh ready restores it
        return False

    def wake_allowed(self, key, recipient, generation):
        """Host only. May this wake reach a session bound to process `generation`?

        It must be the process bound now and the one that said ready; for an
        assignment, also the one the attempt was dispatched to.
        """
        current = self.__identity.current(recipient)
        if not current or generation != {name: current[name] for name in GENERATION}:
            return False
        kind, _, rest = key.partition(":")
        if kind == "escalation":
            return self.still_ready(recipient)
        return (
            kind == "assign"
            and self.still_ready(recipient)
            and self.__dispatches.went_to(rest, recipient, current)
        )

    # Agent operations

    def inspect(self, credential, task_id):
        name = self.__caller(credential)
        task = self.__task(task_id)
        lead, workers = self.__team(task)
        if name != lead:
            if not (name in workers and name == task["assignee"]):
                raise Denied("not-assignee" if name in workers else "unrelated")
            # A nomination shows a worker nothing until it has been delivered.
            self.__delivered(name, task_id, task)
        return self.__metadata(task)

    def authorize(self, credential, task_id, revision, note):
        name, task = self.__lead(credential, task_id, revision)
        if task["assignee"] is not None and task["assignee"] not in self.__team(task)[1]:
            raise Denied("unrelated")
        self.__router.authorize(self.__tokens[name], task_id, revision, note)
        return self.__metadata(self.__task(task_id))

    def assign(self, credential, task_id, revision, assignee):
        """Choose the executor. This authorizes nothing; the lead stays accountable."""
        name, task = self.__lead(credential, task_id, revision)
        if assignee not in self.__team(task)[1]:
            raise Denied("unrelated")
        self.__router.assign(
            self.__tokens[name], task_id, revision, assignee, note="assigned"
        )
        # Even to the same worker: the old dispatch no longer permits a report.
        self.__dispatches.retire(task_id, task["attempt_id"])
        return self.__metadata(self.__task(task_id))

    def ready(self, credential):
        """A bound worker can take an assignment; a bound lead, notifications."""
        name = self.__caller(credential)
        lead = any(name == lead for lead, _ in self.__teams.values())
        if not lead and not any(name in w for _, w in self.__teams.values()):
            raise Denied("unrelated")
        self.__ready.pop(name, None)
        self.__deferred.pop(name, None)
        # Saying ready never takes an agent from work already claimed for it: the
        # router's idle would drop the reservation and admit a second assignment.
        held = self.__reservation(name)
        if held is not None:
            self.__deferred[name] = held
        elif lead:
            self.__routed("lead_ready", self.__tokens[name])
        else:
            self.__router.set_status(self.__tokens[name], "idle")
        self.__ready[name] = self.__identity.authenticate(credential)

    def inbox(self, credential):
        """The lead's open incidents. Identifiers only; reading consumes nothing."""
        name = self.__caller(credential)
        roles = {role for role, (lead, _) in self.__teams.items() if lead == name}
        if not roles:
            raise Denied("not-lead")
        incidents = []
        for row in self.__routed("lead_incidents", self.__tokens[name]):
            identifier = _shaped(row["incident_id"], IDENTIFIER)
            # Another role's row is shown only to its designated coordinator.
            if identifier is None or (
                row["role"] not in roles and row.get("coordinating") is not True
            ):
                continue
            incidents.append(
                {
                    "incident_id": identifier,
                    "task_id": row["task_id"],
                    "attempt_id": row["attempt_id"],
                    "pickable": row["pickable"] is True,
                }
            )
        return {"incidents": incidents}

    def report(
        self, credential, task_id, attempt_id, revision, kind, evidence, report_key=None
    ):
        """Pickup, blockage or closure, by the process the attempt was sent to."""
        if self.__routing.busy:  # before anything touches the router mid-report
            raise Denied("report-in-progress")
        name = self.__caller(credential)
        task = self.__task(task_id)
        if name not in self.__team(task)[1]:
            raise Denied("unrelated")
        if name != task["assignee"]:
            raise Denied("not-assignee")
        if attempt_id != task["attempt_id"]:
            raise Denied("stale-attempt")
        if kind not in REPORTS:
            raise Denied("unknown-report")
        digest = hashlib.sha256(repr((name, attempt_id, kind, evidence)).encode()).hexdigest()
        if type(revision) is not int or type(task["revision"]) is not int:
            raise Denied("stale-revision")
        if revision > task["revision"]:
            raise Denied("future-revision")
        # The router's own generation for this recipient. Without it no key is
        # looked up and nothing is sent.
        generation = next(
            (
                attempt.get("recipient_generation")
                for attempt in task.get("attempts", ())
                if attempt.get("id") == attempt_id and attempt.get("recipient") == name
            ),
            None,
        )
        bound = type(generation) is int
        scope = (task_id, name, generation)
        noted = bound and report_key and self.__dispatches.accepted(*scope, report_key)
        if noted and noted != digest:
            raise Denied("report-key-reused")
        # Read only: what the router itself says it applied, exactly.
        applied = bound and bool(report_key) and any(
            (
                record.get("task_id"),
                record.get("attempt_id"),
                record.get("agent"),
                record.get("kind"),
                record.get("evidence"),
                record.get("report_key"),
                record.get("disposition"),
            )
            == (task_id, attempt_id, name, kind, evidence, report_key, "applied")
            and record.get("generation") == generation
            for record in task.get("reports", ())
        )
        # A retry of an accepted report, or one applied and lost before it was
        # noted here. Nothing is sent to the router and nothing changes there.
        if noted or (applied and revision != task["revision"]):
            self.__same_process(name, task_id, task)
            if not applied:
                raise Denied("report-rejected")
            self.__dispatches.accept(*scope, report_key, digest)
            return self.__metadata(task)
        if revision != task["revision"]:
            raise Denied("stale-revision")
        self.__delivered(name, task_id, task)
        self.__cleared(task)
        if kind == "complete" and (
            task["state"] == "delivered" or task["ack_state"] != "acknowledged"
        ):
            # The router would accept completion as an implicit pickup.
            raise Denied("not-picked-up")
        if task["state"] not in REPORTS[kind]:
            raise Denied("wrong-state")
        self.__live_lease(task)
        if kind == "complete":
            if not evidence:
                raise Denied("missing-evidence")
            pinned = [task[key] for key in PINNED]
            try:
                verified = self.__verify(task_id, attempt_id, revision, evidence)
            except Exception:
                verified = False
            if verified is not True:
                raise Denied("unverified-evidence")
            # Verification takes time: everything checked before it is checked again.
            if self.__caller(credential) != name:
                raise Denied("identity-changed")
            task = self.__task(task_id)
            self.__cleared(task)
            if [task[key] for key in PINNED] != pinned:
                raise Denied("state-changed")
            self.__delivered(name, task_id, task)
            self.__live_lease(task)
        if not bound:
            raise Denied("no-generation")
        self.__submit(
            credential,
            name,
            task_id,
            task,
            attempt_id,
            kind,
            evidence,
            report_key,
            revision,
        )
        if report_key:
            self.__dispatches.accept(*scope, report_key, digest)
        return self.__metadata(self.__task(task_id))

    def __submit(
        self,
        credential,
        name,
        task_id,
        task,
        attempt_id,
        kind,
        evidence,
        report_key,
        revision,
    ):
        """The router's transactional report. Anything not accepted is a refusal."""

        def recheck(context):
            expected = (task_id, attempt_id, name, revision)
            keys = ("task", "attempt", "agent", "revision")
            if tuple(context[key] for key in keys) != expected:
                raise Denied("context-mismatch")
            if self.__caller(credential) != name:
                raise Denied("identity-changed")
            self.__same_process(name, task_id, task)
            self.__live_lease(task)

        with self.__routing.permitting(recheck) as permit:
            try:
                result = self.__router.report(
                    self.__tokens[name],
                    task_id,
                    attempt_id,
                    kind,
                    evidence,
                    report_key=report_key,
                    expected_revision=revision,
                )
            except Exception:  # the router's own wording is not passed on
                result = None
        if _disposition(result) is None:
            raise Denied(permit.reason or "report-rejected")

    # Commitments. These need a router built with CommitmentRouter; the router
    # rechecks leadership inside each write.

    def open(
        self,
        credential,
        role,
        payload,
        criteria,
        authority,
        dedupe_key,
        deadline,
        grant=None,
        parent=None,
        parent_revision=None,
    ):
        name = self.__caller(credential)
        if role not in self.__teams:
            raise Denied("unrelated")
        task_id = self.__routed(
            "open_commitment",
            self.__tokens[name],
            role=role,
            grant=grant,
            payload=payload,
            criteria=criteria,
            authority=authority,
            dedupe_key=dedupe_key,
            deadline=deadline,
            parent=parent,
            parent_revision=parent_revision,
        )
        return self.__metadata(self.__task(task_id))

    def depend(self, credential, task_id, revision, name, detail):
        lead, _ = self.__lead(credential, task_id, revision)
        self.__routed(
            "add_dependency", self.__tokens[lead], task_id, revision, name, detail
        )
        return self.__metadata(self.__task(task_id))

    def satisfy(self, credential, task_id, revision, name, evidence):
        lead, _ = self.__lead(credential, task_id, revision)
        self.__routed(
            "satisfy_dependency",
            self.__tokens[lead],
            task_id,
            revision,
            name,
            evidence,
        )
        return self.__metadata(self.__task(task_id))

    def ask(
        self,
        credential,
        task_id,
        revision,
        ref,
        question,
        recommendation,
        alternatives,
        consequence,
        continuing,
    ):
        name = self.__caller(credential)
        if name != self.__team(self.__task(task_id))[0]:
            raise Denied("not-lead")
        # The router checks the revision after it has recognized an exact retry.
        self.__routed(
            "raise_decision",
            self.__tokens[name],
            task_id,
            revision,
            ref,
            question=question,
            recommendation=recommendation,
            alternatives=alternatives,
            consequence=consequence,
            continuing=continuing,
        )
        return self.__metadata(self.__task(task_id))

    def waive(self, credential, task_id, revision, child, reason):
        name, _ = self.__lead(credential, task_id, revision)
        self.__routed(
            "waive_child", self.__tokens[name], task_id, revision, child, reason
        )
        return self.__metadata(self.__task(task_id))

    def close(self, credential, task_id, revision, evidence, summary=None):
        """The accountable lead verifies the outcome. The return is the host's job."""
        if self.__routing.busy:
            raise Denied("report-in-progress")
        name, _ = self.__lead(credential, task_id, revision)
        if not evidence:
            raise Denied("missing-evidence")

        def recheck(context):
            expected = (task_id, 0, name, revision)
            keys = ("task", "attempt", "agent", "revision")
            if tuple(context[key] for key in keys) != expected:
                raise Denied("context-mismatch")
            if self.__caller(credential) != name:
                raise Denied("identity-changed")

        with self.__routing.permitting(recheck) as permit:
            try:
                self.__router.close_commitment(
                    self.__tokens[name], task_id, revision, evidence, summary
                )
            except Exception:
                raise Denied(permit.reason or "close-refused") from None
        return self.__metadata(self.__task(task_id))

    def pickup(self, credential, incident_id, attempt_id):
        """The lead has a supervision incident. The router checks who and which."""
        name = self.__caller(credential)
        self.__routed("pickup_incident", self.__tokens[name], incident_id, attempt_id)
        return {"incident_id": incident_id, "picked_up": True}

    def commitment(self, credential, task_id):
        """Identifiers and states only: no questions, answers or evidence."""
        name = self.__caller(credential)
        task = self.__task(task_id)
        lead, _ = self.__team(task)
        record = self.__routed("commitment", task_id)
        parent = record["parent_id"]
        above = parent is not None and self.__team(self.__task(parent))[0] == name
        if name != lead and not above:
            raise Denied("not-lead")
        returned = record["return"]
        return {
            "task_id": record["task_id"],
            "parent_id": parent,
            "accountable": lead,
            "phase": record["phase"],
            "state": record["state"],
            "revision": record["revision"],
            "authority": record["authority"],
            "deadline": record["deadline"],
            "return_path": _shaped(record["route"], RETURN_PATH),
            "return_status": returned and returned["status"],
            "open_dependencies": [
                d["name"] for d in record["dependencies"] if d["satisfied"] is None
            ],
            "unanswered": [
                d["ref"] for d in record["decisions"] if d["answered"] is None
            ],
            "children": [
                {"task_id": c["id"], "state": c["state"], "waived": bool(c["waived"])}
                for c in record["children"]
            ],
        }

    def __routed(self, operation, *args, **kwargs):
        method = getattr(self.__router, operation, None)
        if method is None:
            raise Denied("commitments-unavailable")
        try:
            return method(*args, **kwargs)
        except Exception:  # the router's own wording is not passed on
            raise Denied("refused") from None

    # Authority

    def __caller(self, credential):
        identity = self.__identity.authenticate(credential)
        if not identity or identity["name"] not in self.__tokens:
            raise Denied("unverified-requester")
        if self.__clock() >= identity["expires"]:
            raise Denied("lease-expired")
        current = self.__identity.current(identity["name"])
        if not current or any(current[key] != identity[key] for key in GENERATION):
            raise Denied("identity-changed")
        return identity["name"]

    def __same_process(self, name, task_id, task):
        """A fresh credential does not give a replacement its predecessor's attempt."""
        bound = self.__dispatches.get(task_id, task["attempt_id"])
        if not bound:
            raise Denied("not-dispatched")
        current = self.__identity.current(name)
        if not current or bound != (name, *(current[key] for key in GENERATION)):
            raise Denied("identity-changed")

    def __delivered(self, name, task_id, task):
        """This process was sent this attempt, and the router says it arrived."""
        self.__same_process(name, task_id, task)
        outcomes = [
            attempt.get("outcome")
            for attempt in task.get("attempts", ())
            if attempt.get("id") == task["attempt_id"] and attempt.get("recipient") == name
        ]
        if not outcomes or any(outcome != "delivered" for outcome in outcomes):
            raise Denied("undelivered-attempt")

    def __cleared(self, task):
        """A hold is its own flag, whatever the state says."""
        if task.get("hold") != 0:
            raise Denied("held")
        if task["authorization"] != "granted":
            raise Denied("not-authorized")

    def __live_lease(self, task):
        lease = task.get("lease_until")
        if lease is not None and (_number(lease) is None or self.__clock() >= lease):
            raise Denied("task-lease-expired")

    def __task(self, task_id):
        try:
            return self.__router.show(task_id)
        except Exception:  # the router's own wording is not passed on
            raise Denied("unknown-task") from None

    def __team(self, task):
        team = self.__teams.get(task["role"])
        if not team:
            raise Denied("unrelated")
        return team

    def __lead(self, credential, task_id, revision):
        name = self.__caller(credential)
        task = self.__task(task_id)
        if name != self.__team(task)[0]:
            raise Denied("not-lead")
        # True equals 1, so a boolean must not pass for a number.
        if type(revision) is bool or type(task_id) is bool:
            raise Denied("stale-revision")
        if revision != task["revision"]:
            raise Denied("stale-revision")
        return name, task

    def __metadata(self, task):
        """Fixed fields only: no payload, notes, evidence or escalation text.

        The accountable lead comes from the trusted team, because the router's
        owner moves to the worker on reports. The next action is derived here.
        """
        lead, workers = self.__team(task)
        state = _shaped(task["state"], LABEL, "unknown")
        ack = "none" if task["ack_state"] is None else task["ack_state"]
        ack = ack if ack in PICKUP else "unknown"
        active, history = [], []
        for escalation in task["escalations"]:
            identifier = _shaped(escalation["id"], IDENTIFIER)
            if identifier is None:
                continue
            resolved = (
                escalation.get("resolved_at") is not None
                or escalation.get("status") == "closed"
            )
            (history if resolved else active).append(identifier)
        deadline = _number(task["deadline"])
        # Verified is not finished: a root stays open until its return is confirmed.
        status = getattr(self.__router, "return_status", None)
        returning = status(task["id"]) if status and state == "completed" else None
        if returning and returning != "delivered":
            state = {
                "uncertain": "return-uncertain",
                "failed": "return-failed",
            }.get(returning, "verified-awaiting-return")
            next_action = (
                "reconcile-return"
                if returning in ("uncertain", "failed")
                else "await-return"
            )
            upcoming = [deadline]
        elif state in CLOSED:
            next_action, upcoming = "none", []
        else:
            review = active or task.get("hold") != 0
            next_action = "lead-review" if review else PICKUP.get(ack, "unknown")
            upcoming = [deadline]
            if ack == "awaiting":
                upcoming.append(_number(task.get("ack_by")))
            if ack in DELIVERED:
                upcoming.append(_number(task.get("lease_until")))
        now = self.__clock()
        return {
            "task_id": _shaped(task["id"], IDENTIFIER),
            "role": task["role"],  # a trusted team key, or __team refused it
            "accountable": lead,
            "executor": task["assignee"] if task["assignee"] in workers else None,
            "state": state,
            "authorization": _shaped(task["authorization"], LABEL, "unknown"),
            "ack_state": ack,
            "next_action": next_action,
            "deadline": deadline,
            "next_deadline": min(
                (due for due in upcoming if due is not None and due > now), default=None
            ),
            "revision": task["revision"] if type(task["revision"]) is int else None,
            "attempt_id": _shaped(task["attempt_id"], IDENTIFIER),
            "incident_ids": active,
            "past_incident_ids": history,
            "return_path": _shaped(task["origin"], RETURN_PATH),
        }
