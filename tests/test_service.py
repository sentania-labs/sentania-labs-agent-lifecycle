"""The trusted service with synthetic processes and disposable databases."""

import contextlib
import hashlib
import json
import os
import socket
import tempfile
import threading
import unittest

from agent_lifecycle.process import Info
from agent_lifecycle.service import Host, Peer, PrivateDatabases, ProcessBindings
from agent_lifecycle.supervision import Denied, Supervisor
from agent_lifecycle.wake import CodexAppServerWake

try:
    from routing import CommitmentRouter, StaticBindings
except ImportError:
    CommitmentRouter = None

UID = 4242


class Procs:
    """pid -> (start, uid, environment). The environment is never consulted."""

    def __init__(self):
        shared = {"HC_TERMINAL_ID": "term-a"}
        self.table = {
            100: (1, UID, shared),  # the first session's bound process
            101: (2, UID, {}),  # the build lead
            102: (3, UID, {}),  # the worker
            103: (6, UID, {}),  # the lead of another domain
            200: (4, UID, shared),  # shared app server started from that session
            300: (5, UID, shared),  # a resumed second session behind that server
        }

    def boot_id(self):
        return "boot"

    def inspect(self, pid):
        if pid not in self.table:
            return None
        start, uid, _ = self.table[pid]
        return Info(start=start, uid=uid, argv=("x",))

    def alive(self, identity):
        info = self.inspect(identity["pid"])
        return info is not None and info.start == identity["start"]


def process(pid, start):
    return {"boot": "boot", "pid": pid, "start": start}


class LeadSession:
    """An app-server stand-in for the lead's one thread, starting behind a draft."""

    atomic_guard = True

    def __init__(self):
        self.calls, self.draft, self.generation = [], True, None

    def version(self):
        return "pinned"

    def hold(self, thread):
        return contextlib.nullcontext()

    def thread_state(self, thread):
        return {
            "threadId": thread,
            "generation": self.generation,
            "exclusive": True,
            "activeTurnId": None,
            "pendingPrompt": False,
            "draft": self.draft,
        }

    def turn_start(self, thread, text, guard):
        self.calls.append(thread)


class BindingTest(unittest.TestCase):
    def setUp(self):
        self.procs = Procs()
        self.bindings = ProcessBindings(self.procs, lambda: 0)
        self.bindings.bind("first", UID, process(100, 1), 60)

    def test_inherited_terminal_id_and_uid_establish_nothing(self):
        self.assertEqual(self.bindings.authenticate(Peer(100, UID))["name"], "first")
        self.assertIsNone(self.bindings.authenticate(Peer(300, UID)))
        self.assertIsNone(self.bindings.authenticate(Peer(200, UID)))
        self.assertIsNone(self.bindings.authenticate({"pid": 100, "uid": UID}))
        self.assertIsNone(self.bindings.authenticate("first"))

    def test_reused_pid_is_another_generation(self):
        self.procs.table[100] = (9, UID, {})
        self.assertIsNone(self.bindings.authenticate(Peer(100, UID)))
        self.assertIsNone(self.bindings.current("first"))

    def test_one_process_cannot_be_two_agents(self):
        self.bindings.bind("shared", UID, process(200, 4), 60)
        with self.assertRaises(Denied):
            self.bindings.bind("resumed", UID, process(200, 4), 60)


class PrivateDatabasesTest(unittest.TestCase):
    def test_shared_uid_open_directory_and_second_service_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            other = os.getuid() + 1
            for uids in ([], [os.getuid()], [0]):
                with self.assertRaises(Denied):
                    PrivateDatabases(directory, uids)
            held = PrivateDatabases(directory, [other])
            with self.assertRaises(Denied):
                PrivateDatabases(directory, [other])
            held.close()
            os.chmod(directory, 0o750)
            with self.assertRaises(Denied):
                PrivateDatabases(directory, [other])


@unittest.skipIf(CommitmentRouter is None, "routing commitments are not on PYTHONPATH")
class ServiceTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory, self.procs = directory.name, Procs()
        self.now = 1000.0
        self.session = self.waker = None  # no waker unless a test asks for one
        self.start_host()
        self.host.tokens["ann"] = self.router.register(
            "ann", "build", registrar=self.host.registrar
        )
        self.serve()

    def start_host(self):
        """What a host does on every start, short of registering workers."""
        if self.session:
            self.waker = CodexAppServerWake(
                self.session,
                os.path.join(self.directory, "wakes.db"),
                "pinned",
                enabled=True,
            )
            self.addCleanup(self.waker.close)
        host = Host(
            self.directory,
            [UID],
            bindings=StaticBindings(
                {
                    "build": ("boss", hashlib.sha256(b"boss-token").hexdigest()),
                    "executive": ("exec", hashlib.sha256(b"exec-token").hexdigest()),
                }
            ),
            teams={
                "build": {"lead": "boss", "workers": ("ann",)},
                "executive": {"lead": "exec", "workers": ()},
            },
            verify=lambda task, attempt, revision, evidence: evidence == "good",
            verifier=lambda context, evidence: evidence == "good",
            procs=self.procs,
            clock=lambda: self.now,
            approve_summary=lambda context, summary: summary == "done",
            waker=self.waker,
        )
        self.addCleanup(host.close)
        self.host = host
        self.router = host.router
        self.router.enroll_lead("boss-token", "build")
        host.tokens["boss"] = "boss-token"
        self.router.enroll_lead("exec-token", "executive")
        host.tokens["exec"] = "exec-token"

    def serve(self, worker_start=3):
        self.host.identity.bind("boss", UID, process(101, 2), 60)
        self.host.identity.bind("exec", UID, process(103, 6), 60)
        if self.waker:
            self.session.generation = self.host.identity.current("boss")
            self.waker.bind("boss", "th", self.session.generation)
        if worker_start is not None:  # None: there is no worker process to bind
            self.host.identity.bind("ann", UID, process(102, worker_start), 60)
        self.service = self.host.serve()
        self.broker = self.host.broker
        self.lead, self.worker = Peer(101, UID), Peer(102, UID)

    def restart(self, worker_start):
        token = self.host.tokens["ann"]
        self.host.close()
        self.start_host()
        self.host.tokens["ann"] = token
        self.serve(worker_start)

    def assert_cannot_pick_up(self, attempt):
        answer = self.call(
            self.lead, "pickup", incident_id="inc-1", attempt_id=attempt
        )
        self.assertFalse(answer["ok"])
        routed = self.host.incident_routing()
        self.assertFalse(routed.may_pick_up("inc-1"))
        routed.settle("inc-1", "boss")  # the supervisor's acknowledgment path
        self.assertIsNone(routed.picked_up("inc-1"))
        self.assertEqual(self.supervise(), "pending")

    def test_reused_worker_pid_cannot_pick_up_the_original_incident(self):
        task, attempt = self.dispatched()
        self.supervise()
        self.procs.table[102] = (88, UID, {})  # same pid, another process
        self.assert_cannot_pick_up(attempt)  # the old binding is dead
        self.host.identity.bind("ann", UID, process(102, 88), 60)
        self.assert_cannot_pick_up(attempt)  # rebound is still not the dispatched one
        self.restart(worker_start=88)
        self.assert_cannot_pick_up(attempt)  # nor after a restart
        self.assertIn("incident_wake:inc-1", self.open_reasons(task))

    def test_vanished_worker_cannot_have_its_incident_picked_up(self):
        task, attempt = self.dispatched()
        self.supervise()
        del self.procs.table[102]  # gone, and nothing is rebound
        self.assert_cannot_pick_up(attempt)
        self.restart(worker_start=None)
        self.assert_cannot_pick_up(attempt)
        self.assertIn("incident_wake:inc-1", self.open_reasons(task))

    def test_pickup_survives_a_restart_with_the_same_process(self):
        task, attempt = self.dispatched()
        self.supervise()
        self.restart(worker_start=3)
        self.ok(self.lead, "pickup", incident_id="inc-1", attempt_id=attempt)
        self.assertNotIn("incident_wake:inc-1", self.open_reasons(task))

    def call(self, peer, op, **args):
        return self.service.handle(peer, {"op": op, "args": args})

    def ok(self, peer, op, **args):
        answer = self.call(peer, op, **args)
        self.assertTrue(answer["ok"], answer)
        return answer["result"]

    def revision(self, task):
        return self.router.show(task)["revision"]

    def opened(self, key="k"):
        self.router.grant_root(
            key,
            "build",
            "slack:thread-1",
            ["change"],
            5000,
            registrar=self.host.registrar,
        )
        return self.ok(
            self.lead,
            "open",
            role="build",
            grant=key,
            payload="do it",
            criteria="works",
            authority=["change"],
            dedupe_key=key,
            deadline=5000,
        )["task_id"]

    def test_worker_evidence_then_lead_close(self):
        task = self.opened()
        self.ok(
            self.lead,
            "authorize",
            task_id=task,
            revision=self.revision(task),
            note="ok",
        )
        self.ok(
            self.lead,
            "assign",
            task_id=task,
            revision=self.revision(task),
            assignee="ann",
        )
        self.ok(self.worker, "ready")
        self.broker.pump()
        attempt = self.router.show(task)["attempt_id"]
        for kind, evidence in (("ack", "started"), ("complete", "good")):
            self.ok(
                self.worker,
                "report",
                task_id=task,
                attempt_id=attempt,
                revision=self.revision(task),
                kind=kind,
                evidence=evidence,
                report_key=kind,
            )
        # No waker: the work was delivered to the inbox and flagged once.
        reasons = [e["reason"] for e in self.router.show(task)["escalations"]]
        self.assertEqual(reasons.count("wake_unavailable"), 1)
        view = self.ok(self.lead, "commitment", task_id=task)
        self.assertEqual((view["phase"], view["state"]), ("verifying", "acked"))
        refused = self.call(
            self.worker,
            "close",
            task_id=task,
            revision=self.revision(task),
            evidence="good",
        )
        self.assertFalse(refused["ok"])
        closed = self.ok(
            self.lead,
            "close",
            task_id=task,
            revision=self.revision(task),
            evidence="good",
            summary="done",
        )
        self.assertEqual(
            (closed["state"], closed["next_action"]),
            ("verified-awaiting-return", "await-return"),
        )
        view = self.ok(self.lead, "commitment", task_id=task)
        self.assertEqual((view["phase"], view["return_status"]), ("verified", "pending"))

        class Lost:
            def supports(self, route):
                return True

            def send(self, route, message):
                raise TimeoutError

        self.router.deliver_returns(Lost(), registrar=self.host.registrar)
        shown = self.ok(self.lead, "inspect", task_id=task)
        self.assertEqual(
            (shown["state"], shown["next_action"]),
            ("return-uncertain", "reconcile-return"),
        )

    def test_booleans_are_not_numbers(self):
        task = self.opened()
        self.assertEqual((task, self.revision(task)), (1, 1))
        for args in ({"task_id": task, "revision": True}, {"task_id": True, "revision": 1}):
            answer = self.call(self.lead, "authorize", note="no", **args)
            self.assertEqual(answer, {"ok": False, "reason": "bad-request"})
            with self.assertRaises(Denied):
                self.broker.authorize(self.lead, note="no", **args)
        self.assertEqual(self.router.show(task)["authorization"], "pending")

    def test_deferred_wake_dies_with_its_assignment(self):
        class Client:
            atomic_guard = True
            calls = []
            draft = True

            def version(self):
                return "pinned"

            def hold(self, thread):
                return contextlib.nullcontext()

            def thread_state(self, thread):
                return {
                    "threadId": thread,
                    "generation": "g1",
                    "exclusive": True,
                    "activeTurnId": None,
                    "pendingPrompt": False,
                    "draft": self.draft,
                }

            def turn_start(self, thread, text, guard):
                self.calls.append(thread)

        client = Client()
        cancelled, first = self.dispatched()
        reassigned = self.opened("k2")
        self.ok(
            self.lead,
            "authorize",
            task_id=reassigned,
            revision=self.revision(reassigned),
            note="ok",
        )
        second = self.dispatch(reassigned)
        wake = CodexAppServerWake(
            client,
            self.host.databases.path("wakes.db"),
            "pinned",
            enabled=True,
            eligible=self.router.wake_eligible,
        )
        self.addCleanup(wake.close)
        wake.bind("ann", "th", "g1")
        for attempt in (first, second):
            self.assertEqual(wake.wake(f"assign:{attempt}", "ann", "g1"), "deferred")
        self.router.cancel(
            "boss-token", cancelled, self.revision(cancelled), "not needed"
        )
        self.router.reconcile(
            "boss-token", reassigned, self.revision(reassigned), False, "not seen"
        )
        self.router.assign(
            "boss-token", reassigned, self.revision(reassigned), "ann"
        )
        client.draft = False
        self.assertEqual(
            wake.recheck(),
            {f"assign:{first}": "obsolete", f"assign:{second}": "obsolete"},
        )
        self.assertEqual(client.calls, [])

    def dispatched(self):
        task = self.opened()
        self.ok(
            self.lead,
            "authorize",
            task_id=task,
            revision=self.revision(task),
            note="ok",
        )
        return task, self.dispatch(task)

    def dispatch(self, task):
        self.ok(
            self.lead,
            "assign",
            task_id=task,
            revision=self.revision(task),
            assignee="ann",
        )
        self.ok(self.worker, "ready")
        self.broker.pump()
        return self.router.show(task)["attempt_id"]

    def pick_up_work(self, task, attempt):
        self.ok(
            self.worker,
            "report",
            task_id=task,
            attempt_id=attempt,
            revision=self.revision(task),
            kind="ack",
            evidence="started",
            report_key=f"ack-{attempt}",
        )

    def supervise(self, incident_id="inc-1", start=3):
        """One supervisor pass over a fresh copy, as after a restart."""
        supervisor = Supervisor()
        supervisor.routed = self.host.incident_routing()
        supervisor.clock = lambda: 1000.0
        incident = {
            "id": incident_id,
            "delivery": "pending",
            "deadline": 1300.0,
            "overdue": False,
            "escalation": None,
            "worker_address": "term-b",
            "worker_process": process(102, start),
        }
        supervisor._sync_routing(
            {"assignments": {"ann": "boss"}, "incidents": {"ann": incident}}
        )
        return incident["delivery"]

    def open_reasons(self, task):
        return sorted(
            e["reason"]
            for e in self.router.show(task)["escalations"]
            if e["resolved_at"] is None
        )

    def test_pickup_clears_only_its_own_wake(self):
        task, attempt = self.dispatched()
        self.assertEqual(self.supervise(), "pending")
        both = ["incident_wake:inc-1", "wake_unavailable"]
        self.assertEqual(self.open_reasons(task), both)
        before = self.router.show(task)
        for peer, wanted in ((self.worker, attempt), (self.lead, attempt + 1)):
            answer = self.call(peer, "pickup", incident_id="inc-1", attempt_id=wanted)
            self.assertFalse(answer["ok"])
        self.ok(self.lead, "pickup", incident_id="inc-1", attempt_id=attempt)
        self.ok(self.lead, "pickup", incident_id="inc-1", attempt_id=attempt)
        self.assertEqual(self.open_reasons(task), ["wake_unavailable"])
        self.assertEqual(self.supervise(), "acknowledged")
        self.assertEqual(self.supervise(), "acknowledged")
        after = self.router.show(task)
        for key in ("state", "revision", "attempt_id", "deadline"):
            self.assertEqual(after[key], before[key], key)
        self.assertEqual(len(after["attempts"]), 1)
        self.pick_up_work(task, attempt)
        self.assertEqual(self.open_reasons(task), [])

    def test_replaced_attempt_or_process_cannot_clear(self):
        task, old = self.dispatched()
        self.supervise("other-process", start=99)
        self.assertNotIn("incident_wake:other-process", self.open_reasons(task))
        self.supervise()
        self.pick_up_work(task, old)
        new = self.dispatch(task)
        self.assertNotEqual(new, old)
        for attempt in (old, new):
            answer = self.call(
                self.lead, "pickup", incident_id="inc-1", attempt_id=attempt
            )
            self.assertFalse(answer["ok"])
        self.assertEqual(self.supervise(), "pending")
        self.assertEqual(
            self.open_reasons(task), ["incident_wake:inc-1", "wake_unavailable"]
        )
        self.assertNotEqual(self.router.show(task)["state"], "completed")

    def inbox(self, peer=None):
        return self.ok(peer or self.lead, "inbox")["incidents"]

    def delivered_to_lead(self):
        return self.router.db.execute(
            "SELECT count(*) FROM inbox WHERE recipient='boss'"
        ).fetchone()[0]

    def test_lead_readiness_delivers_once_and_inbox_survives_restart(self):
        task, attempt = self.dispatched()
        self.supervise()
        self.broker.pump()
        self.assertEqual(self.delivered_to_lead(), 0)  # not ready yet
        self.ok(self.lead, "ready")
        self.broker.pump()
        delivered = self.delivered_to_lead()
        self.assertGreater(delivered, 0)
        wanted = [
            {
                "incident_id": "inc-1",
                "task_id": task,
                "attempt_id": attempt,
                "pickable": True,
            }
        ]
        before = self.router.show(task)
        self.assertEqual(self.inbox(), wanted)
        self.assertEqual(self.inbox(), wanted)  # reading consumes nothing
        self.assertEqual(self.router.show(task), before)  # and approves nothing
        self.restart(worker_start=3)
        self.assertEqual(self.inbox(), wanted)
        self.ok(self.lead, "ready")
        self.broker.pump()
        self.assertEqual(self.delivered_to_lead(), delivered)  # no replay
        self.ok(self.lead, "pickup", incident_id="inc-1", attempt_id=attempt)
        self.assertEqual(self.inbox(), [])
        self.restart(worker_start=3)
        self.assertEqual(self.inbox(), [])

    def notices(self, task):
        return sorted(
            (e["reason"], e["status"], e["failures"])
            for e in self.router.show(task)["escalations"]
            if e["resolved_at"] is None
        )

    def ready_with_two_pending(self):
        task, _ = self.dispatched()
        self.supervise()
        self.ok(self.lead, "ready")
        self.assert_notices(task, "pending", 0)
        return task

    def assert_notices(self, task, status, rows):
        self.assertEqual(
            self.notices(task),
            [("incident_wake:inc-1", status, 0), ("wake_unavailable", status, 0)],
        )
        self.assertEqual(self.delivered_to_lead(), rows)

    def assert_held_until_fresh_ready(self, task, peer=None):
        for _ in range(4):  # more passes than there are retries
            self.broker.pump()
        self.assert_notices(task, "pending", 0)
        self.ok(peer or self.lead, "ready")
        self.broker.pump()
        self.assert_notices(task, "delivered", 2)

    def test_unbind_after_ready_holds_notifications(self):
        task = self.ready_with_two_pending()
        self.host.identity.unbind("boss")
        self.broker.pump()
        self.assert_notices(task, "pending", 0)
        # The same process bound again is a new binding, not the ready one.
        self.host.identity.bind("boss", UID, process(101, 2), 60)
        self.assert_held_until_fresh_ready(task)

    def test_rebind_after_ready_holds_notifications(self):
        task = self.ready_with_two_pending()
        self.procs.table[104] = (7, UID, {})
        self.host.identity.bind("boss", UID, process(104, 7), 60)
        self.assert_held_until_fresh_ready(task, Peer(104, UID))

    def test_same_process_rebind_after_ready_holds_notifications(self):
        task = self.ready_with_two_pending()
        before = self.host.identity.authenticate(self.lead)
        self.host.identity.bind("boss", UID, process(101, 2), 60)
        after = self.host.identity.authenticate(self.lead)
        # Same pid, start and expiry: only the binding tells them apart.
        self.assertNotEqual(before.pop("binding"), after.pop("binding"))
        self.assertEqual(before, after)
        self.assert_held_until_fresh_ready(task)

    def test_broker_restart_after_ready_holds_notifications(self):
        task = self.ready_with_two_pending()
        self.restart(worker_start=3)
        self.assert_held_until_fresh_ready(task)

    def test_lease_expiry_after_ready_holds_notifications(self):
        task = self.ready_with_two_pending()
        self.now += 60
        self.broker.pump()
        self.assert_notices(task, "pending", 0)
        self.assertEqual(self.call(self.lead, "ready")["reason"], "lease-expired")
        self.host.identity.bind("boss", UID, process(101, 2), 60)
        self.assert_held_until_fresh_ready(task)

    def two_deferred_wakes(self):
        """Both notifications delivered to the inbox, their wakes behind a draft."""
        self.session = LeadSession()
        self.restart(worker_start=3)  # the same host, now with a waker
        task = self.ready_with_two_pending()
        self.broker.pump()
        self.assert_notices(task, "delivered", 2)
        rows = self.waker.db.execute("SELECT status FROM wakes").fetchall()
        self.assertEqual(rows, [("pending",), ("pending",)])
        self.assertEqual(self.session.calls, [])
        self.session.draft = False  # clear, from here on
        return task

    def assert_wakes_held(self):
        for _ in range(2):
            self.assertEqual(
                list(self.waker.recheck().values()), ["deferred", "deferred"]
            )
        self.assertEqual(self.session.calls, [])

    def assert_wakes_once_after_ready(self):
        self.assert_wakes_held()
        self.ok(self.lead, "ready")
        self.assertEqual(list(self.waker.recheck().values()), ["sent", "sent"])
        self.assertEqual(self.waker.recheck(), {})
        self.broker.pump()
        self.assertEqual(self.session.calls, ["th", "th"])
        self.assertEqual(self.delivered_to_lead(), 2)

    def test_deferred_wakes_are_held_after_unbind(self):
        self.two_deferred_wakes()
        self.host.identity.unbind("boss")
        self.assert_wakes_held()
        self.host.identity.bind("boss", UID, process(101, 2), 60)
        self.assert_wakes_once_after_ready()

    def test_deferred_wakes_are_held_after_lease_expiry(self):
        self.two_deferred_wakes()
        self.now += 60
        self.assert_wakes_held()
        self.host.identity.bind("boss", UID, process(101, 2), 60)
        self.assert_wakes_once_after_ready()

    def test_deferred_wakes_are_held_after_broker_restart(self):
        self.two_deferred_wakes()
        self.restart(worker_start=3)
        self.assert_wakes_once_after_ready()

    def test_deferred_wakes_are_held_after_same_process_reenrollment(self):
        self.two_deferred_wakes()
        self.host.identity.bind("boss", UID, process(101, 2), 60)
        self.assert_wakes_once_after_ready()

    def replace_lead(self):
        """Another process takes the role and says ready; the session is not rebound."""
        self.procs.table[104] = (7, UID, {})
        self.host.identity.bind("boss", UID, process(104, 7), 60)
        self.ok(Peer(104, UID), "ready")

    def replace_lead_during_state_lookup(self):
        lookup = self.session.thread_state

        def replaced(thread):
            self.session.thread_state = lookup  # once
            self.replace_lead()
            return lookup(thread)

        self.session.thread_state = replaced

    def test_replacement_lead_cannot_wake_the_old_session(self):
        self.two_deferred_wakes()
        self.replace_lead()
        self.assert_wakes_held()
        self.broker.pump()
        self.assertEqual(self.session.calls, [])
        # Binding the new process does not move a wake made for the old one.
        self.waker.bind("boss", "th-2", self.host.identity.current("boss"))
        self.assertEqual(list(self.waker.recheck().values()), ["stale", "stale"])
        self.assertEqual(self.session.calls, [])

    def test_replacement_during_a_retry_lookup_sends_nothing(self):
        self.two_deferred_wakes()
        self.replace_lead_during_state_lookup()
        self.assert_wakes_held()

    def test_replacement_during_the_first_lookup_sends_nothing(self):
        self.session = LeadSession()
        self.restart(worker_start=3)
        task = self.ready_with_two_pending()
        self.session.draft = False
        self.replace_lead_during_state_lookup()
        self.broker.pump()
        # The new lead gets both messages. The first wake waits on the old
        # session; the second is stale and was never recorded.
        self.assert_notices(task, "delivered", 2)
        rows = self.waker.db.execute("SELECT status FROM wakes").fetchall()
        self.assertEqual(rows, [("pending",)])
        self.assertEqual(list(self.waker.recheck().values()), ["deferred"])
        self.assertEqual(self.session.calls, [])

    def test_replacement_worker_cannot_wake_the_old_session(self):
        self.session = LeadSession()
        self.restart(worker_start=3)
        self.session.generation = self.host.identity.current("ann")
        self.waker.bind("ann", "th-ann", self.session.generation)
        self.dispatched()
        self.session.draft = False
        self.procs.table[105] = (9, UID, {})
        self.host.identity.bind("ann", UID, process(105, 9), 60)
        self.assertEqual(list(self.waker.recheck().values()), ["deferred"])
        self.assertEqual(self.session.calls, [])
        self.host.identity.bind("ann", UID, process(102, 3), 60)
        self.assertEqual(list(self.waker.recheck().values()), ["deferred"])
        self.ok(self.worker, "ready")  # a new binding needs a fresh ready
        self.assertEqual(list(self.waker.recheck().values()), ["sent"])
        self.assertEqual(self.session.calls, ["th-ann"])

    def swap_after_claim(self, mutate):
        claim = self.waker._claim

        def swapped(*args):
            won = claim(*args)
            self.waker._claim = claim  # once
            mutate()
            return won

        self.waker._claim = swapped

    def record_targets(self):
        """At each turn: was the session's process still the bound one?"""
        targets = []
        self.session.turn_start = lambda thread, text, guard: targets.append(
            self.host.identity.current("boss") == self.session.generation
        )
        return targets

    def other_thread_rebinds(self):
        self.procs.table[104] = (7, UID, {})
        other = threading.Thread(
            target=self.host.identity.bind,
            args=("boss", UID, process(104, 7), 60),
        )
        self.addCleanup(other.join, 5)

        def mutate():
            other.start()
            other.join(0.3)
            self.assertTrue(other.is_alive())  # held off until the send is over

        self.swap_after_claim(mutate)

    def first_send(self):
        self.session = LeadSession()
        self.restart(worker_start=3)
        self.ready_with_two_pending()
        self.session.draft = False
        return self.record_targets()

    def test_rebind_after_the_first_claim_waits_for_the_send(self):
        targets = self.first_send()
        self.other_thread_rebinds()
        self.broker.pump()
        self.assertTrue(targets)
        self.assertTrue(all(targets), targets)

    def test_rebind_after_a_retry_claim_waits_for_the_send(self):
        self.two_deferred_wakes()
        targets = self.record_targets()
        self.other_thread_rebinds()
        self.waker.recheck()
        self.assertTrue(targets)
        self.assertTrue(all(targets), targets)

    def test_reentrant_swap_after_the_first_claim_sends_nothing(self):
        targets = self.first_send()
        self.swap_after_claim(self.replace_lead)
        self.broker.pump()
        self.assertEqual(targets, [])

    def test_reentrant_swap_after_a_retry_claim_sends_nothing(self):
        self.two_deferred_wakes()
        targets = self.record_targets()
        self.swap_after_claim(self.replace_lead)
        self.waker.recheck()
        self.assertEqual(targets, [])

    def test_restarted_broker_dispatches_only_after_a_fresh_ready(self):
        task = self.opened()
        self.ok(
            self.lead, "authorize", task_id=task, revision=self.revision(task), note="ok"
        )
        self.ok(
            self.lead, "assign", task_id=task, revision=self.revision(task), assignee="ann"
        )
        self.ok(self.worker, "ready")
        self.restart(worker_start=3)
        before = self.router.show(task)
        for _ in range(4):
            self.broker.pump()
        self.assertEqual(self.router.show(task)["attempts"], before["attempts"])
        self.ok(self.worker, "ready")
        self.broker.pump()
        self.broker.pump()
        shown = self.router.show(task)
        self.assertEqual((shown["state"], len(shown["attempts"])), ("delivered", 1))

    def test_inbox_belongs_to_the_accountable_lead_only(self):
        task, attempt = self.dispatched()
        self.supervise()
        other = Peer(103, UID)
        self.ok(other, "ready")
        self.assertEqual(self.inbox(other), [])
        refused = self.call(other, "pickup", incident_id="inc-1", attempt_id=attempt)
        self.assertFalse(refused["ok"])
        self.assertEqual(
            self.call(self.worker, "inbox"), {"ok": False, "reason": "not-lead"}
        )
        self.assertEqual(
            self.call(Peer(300, UID), "inbox")["reason"], "unverified-requester"
        )
        self.assertEqual(
            self.call(self.lead, "inbox", role="executive")["reason"], "bad-request"
        )
        self.assertEqual(len(self.inbox()), 1)

    def test_rebound_or_reused_lead_process_loses_the_inbox(self):
        self.dispatched()
        self.supervise()
        self.procs.table[104] = (7, UID, {})
        self.host.identity.bind("boss", UID, process(104, 7), 60)
        for op in ("inbox", "ready"):
            self.assertEqual(
                self.call(self.lead, op)["reason"], "unverified-requester", op
            )
        self.assertEqual(len(self.inbox(Peer(104, UID))), 1)
        self.procs.table[104] = (8, UID, {})  # same pid, another process
        self.assertEqual(
            self.call(Peer(104, UID), "inbox")["reason"], "unverified-requester"
        )

    def test_a_replaced_lead_binding_refuses_the_held_token(self):
        self.dispatched()
        self.supervise()
        self.router.bindings = StaticBindings(
            {"build": ("boss", hashlib.sha256(b"rotated").hexdigest())}
        )
        for op in ("inbox", "ready"):
            self.assertEqual(self.call(self.lead, op), {"ok": False, "reason": "refused"})

    def test_stale_incidents_are_listed_as_not_pickable(self):
        task, old = self.dispatched()
        self.supervise()
        self.pick_up_work(task, old)
        self.dispatch(task)
        (entry,) = self.inbox()
        self.assertEqual((entry["attempt_id"], entry["pickable"]), (old, False))
        del self.procs.table[102]
        self.restart(worker_start=None)
        self.assertFalse(self.inbox()[0]["pickable"])

    def test_workers_cannot_register_or_claim_an_identity(self):
        self.assertEqual(
            self.call(self.worker, "register", name="eve", role="build")["reason"],
            "unknown-operation",
        )
        self.assertEqual(
            self.call(Peer(300, UID), "ready")["reason"], "unverified-requester"
        )
        self.assertEqual(
            self.call(self.worker, "ready", terminal="term-a")["reason"], "bad-request"
        )

    def test_socket_uses_the_kernels_answer(self):
        # This process is not bound, whatever it says about itself.
        left, right = socket.socketpair()
        with left, right:
            left.sendall(b'{"op": "ready", "args": {}}\n')
            self.service.serve_connection(right)
            answer = json.loads(left.recv(4096))
        self.assertEqual(answer, {"ok": False, "reason": "unverified-requester"})


if __name__ == "__main__":
    unittest.main()
