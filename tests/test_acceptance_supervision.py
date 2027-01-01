"""A1-A3 supervision acceptance against the real Manager and Store.

Fake clocks, fake processes, synthetic terminals. Nothing live is touched.
Criteria: docs/operating-model.md at 16f4fcd.

PROPOSED API. Names and bounds are proposals, not part of the criteria. The
`requester_address` below is a broker credential, never a bare address.

    core.send(address, text, recipient)
        Deliver a wake. recipient is the verified {"boot", "pid", "start"}; it
        must be compared atomically with delivery. NotStarted = held or changed,
        nothing delivered. CoreError = outcome unknown. Returning means sent,
        NOT picked up. hc send at this revision takes only an address, so real
        atomicity needs Core support that this fake cannot prove.
    Manager.assign(owner_role, worker_role)
        Trusted operator assignment, durable. Where no assignment is made, the
        single role "lead" is taken to own the other roles.
    Manager.inspect(requester_address, role) -> {"role", "incident_id",
        "delivery": "pending"|"sent"|"acknowledged", "next_check"}
    Manager.acknowledge(requester_address, role, incident_id)
    Manager.complete(requester_address, role, incident_id, evidence)
    manager.Denied(Exception) with .reason: "unverified-requester",
        "not-owner", "identity-changed", "stale-incident", "missing-evidence"
    an event whose kind contains "escalat"

    observer.Observer(record_path, state_path, monotonic=, utc=, probe=)
        probe() -> ("running", start_id) | ("exited", None) | None (no scrape)
        .check() -> {"status": "healthy"|"unhealthy"|"stale"|"unknown",
                     "notify": "alert"|"recovery"|None, "incident_open": bool,
                     "sweep_age": number|None, "observed_utc": str}
    observer.evaluate(sample, now_utc) -> status, judged outside the observer

Tests named test_guard_* cover behaviour that already exists.
Not covered: cluster scrape route, notification delivery, expected inventory.
"""

import datetime
import importlib
import json
import pathlib

from agent_lifecycle import manager as manager_module
from agent_lifecycle.herdr import CoreError, NotStarted

from .fakes import Case, Clock, FakeCore


class DraftHeld(NotStarted):
    """The send was held behind an unfinished draft: nothing was delivered."""


class Broker:
    """Trusted broker: a credential is bound to the process it was issued to."""

    def __init__(self, core):
        self.core = core
        self.issued = {}

    def issue(self, address):
        pid = self.core.live[address].pid
        credential = f"cred-{len(self.issued)}"
        self.issued[credential] = {
            "address": address,
            "boot": self.core.procs.boot_id(),
            "pid": pid,
            "start": self.core.procs.inspect(pid).start,
        }
        return credential

    def authenticate(self, credential):
        return self.issued.get(credential)


class WakeCore(FakeCore):
    atomic_send = True

    def __init__(self, procs):
        super().__init__(procs)
        self.sent = []  # delivered
        self.attempts = []
        self.draft = False
        self.uncertain = False
        self.before_deliver = None  # runs once, after every check the caller made

    def send(self, address, text, recipient=None):
        self.attempts.append((address, text))
        if self.before_deliver:
            hook, self.before_deliver = self.before_deliver, None
            hook(address)
        # Everything from here to delivery is the atomic step.
        if self.draft:
            raise DraftHeld("draft")
        if self.live[address].status not in ("idle", "done"):
            raise NotStarted("recipient is not ready")
        if recipient is not None:
            current = self.procs.inspect(self.live[address].pid)
            expected = (recipient["boot"], recipient["pid"], recipient["start"])
            actual = (self.procs.boot_id(), self.live[address].pid, current.start)
            if expected != actual:
                raise NotStarted("recipient changed")
        self.sent.append((address, text))
        if self.uncertain:
            raise CoreError("reply lost")


class Supervision(Case):
    workers = ("one", "two")

    def setUp(self):
        super().setUp()
        self.core = WakeCore(self.procs)
        self.broker = Broker(self.core)
        self.team = self.make_team()
        self.supervisor = self.started(self.team)
        self.assign_owners()
        for name in self.team:
            self.core.change(self.address(name), status="idle")
        # The lead is genuinely resting after a finished turn.
        self.core.change(self.address("lead"), status="done")

    def make_team(self):
        return self.roles(
            lead=self.entry(), one=self.entry(tab="one"), two=self.entry(tab="two")
        )

    def manager(self, roles=None, **options):
        options.setdefault("broker", self.broker)
        options.setdefault(
            "verify_evidence", lambda role, incident, evidence: evidence == "verified"
        )
        return super().manager(roles, **options)

    def assign_owners(self):
        self.supervisor.assign("lead", "one")
        self.supervisor.assign("lead", "two")

    def address(self, role):
        return self.record(role)["address"]

    def cred(self, role="lead"):
        return self.broker.issue(self.address(role))

    def block(self, *names):
        for name in names:
            self.core.change(self.address(name), status="blocked")

    def sweep(self, times=1, step=15):
        events = []
        for _ in range(times):
            self.clock.now += step
            events += self.supervisor.reconcile()["events"]
        return events

    def restart(self):
        self.supervisor = self.manager(self.team)

    def wakes(self):
        lead = self.address("lead")
        return [text for address, text in self.core.sent if address == lead]

    def one_wake(self):
        self.block("one", "two")
        self.sweep()
        self.assertEqual(len(self.wakes()), 1, "GAP: no grouped wake reaches the lead")
        return self.wakes()[0]

    def surface(self, name):
        method = getattr(self.supervisor, name, None)
        self.assertIsNotNone(method, f"GAP: Manager.{name} does not exist")
        return method

    def incident(self, worker="one"):
        return self.surface("inspect")(self.cred(), worker)

    def denied(self, reason, call, *args):
        kind = getattr(manager_module, "Denied", None)
        self.assertIsNotNone(kind, "GAP: manager.Denied does not exist")
        with self.assertRaises(kind) as caught:
            call(*args)
        self.assertEqual(caught.exception.reason, reason)


class A1Queue(Supervision):
    def test_two_blocked_workers_give_one_grouped_wake(self):
        text = self.one_wake()
        self.assertIn("one", text)
        self.assertIn("two", text)
        self.sweep(3)
        self.assertEqual(len(self.wakes()), 1)

    def test_guard_blocked_workers_are_never_answered_or_signalled(self):
        self.block("one", "two")
        blocked = {self.address("one"), self.address("two")}
        self.sweep(5)
        self.assertEqual([a for a, _ in self.core.attempts if a in blocked], [])
        self.assertEqual(self.procs.signalled, [])
        self.assertEqual(self.core.kills, [])


class A1Scope(Supervision):
    """Two owners. "outsider" belongs to "other-lead", not to "lead"."""

    def make_team(self):
        return self.roles(
            lead=self.entry(),
            one=self.entry(tab="one"),
            two=self.entry(tab="two"),
            other_lead=self.entry(tab="other-lead"),
            outsider=self.entry(tab="outsider"),
        )

    def assign_owners(self):
        assign = self.supervisor.assign
        assign("lead", "one")
        assign("lead", "two")
        assign("other-lead", "outsider")

    def test_each_owner_inspects_only_its_own_workers(self):
        self.block("one", "two", "outsider")
        self.sweep()
        inspect = self.surface("inspect")
        lead, other = self.cred(), self.cred("other-lead")
        self.assertEqual(inspect(lead, "one")["role"], "one")
        self.assertEqual(inspect(lead, "two")["role"], "two")
        self.assertEqual(inspect(other, "outsider")["role"], "outsider")
        self.denied("not-owner", inspect, lead, "outsider")
        self.denied("not-owner", inspect, other, "one")

    def test_unassigned_worker_is_denied(self):
        self.block("one")
        self.sweep()
        inspect = self.surface("inspect")
        lead = self.cred()
        self.assertEqual(inspect(lead, "one")["role"], "one")
        self.denied("unassigned", inspect, lead, "other-lead")

    def test_raw_address_is_not_a_credential(self):
        self.denied("unverified-requester", self.supervisor.inspect, self.address("lead"), "one")

    def test_unrelated_worker_is_left_out_of_the_wake(self):
        self.block("one", "two", "outsider")
        self.sweep()
        self.assertEqual(len(self.wakes()), 1, "GAP: no grouped wake reaches the lead")
        self.assertNotIn("outsider", self.wakes()[0])

    def test_unverified_terminal_claiming_the_lead_role_is_denied(self):
        self.block("one")
        self.sweep()
        inspect = self.surface("inspect")
        self.assertEqual(inspect(self.cred(), "one")["role"], "one")
        stranger = self.core.put(labels={"role": "lead"}, cwd=self.work)
        self.denied("unverified-requester", inspect, self.broker.issue(stranger), "one")

    def test_reused_identity_is_denied(self):
        self.block("one")
        self.sweep()
        inspect = self.surface("inspect")
        lead = self.cred()
        self.assertEqual(inspect(lead, "one")["role"], "one")
        old = self.core.live[self.address("lead")]
        self.procs.spawn(old.pid, old.argv)  # same address and pid, new process
        self.denied("identity-changed", inspect, lead, "one")


class A2Continuity(Supervision):
    def test_guard_restart_keeps_blocked_state_without_relaunch_or_repeat(self):
        self.block("one", "two")
        first = self.sweep()
        self.assertEqual(
            sorted(e["role"] for e in first if e["kind"] == "blocked"), ["one", "two"]
        )
        launches = len(self.core.runs)
        self.restart()
        self.assertEqual([e for e in self.sweep(2) if e["kind"] == "blocked"], [])
        self.assertEqual(len(self.core.runs), launches)

    def test_restart_before_pickup_preserves_both_incidents_without_a_repeat(self):
        self.one_wake()
        before = [self.incident(w)["incident_id"] for w in self.workers]
        self.assertEqual(len(set(before)), 2)
        self.restart()
        self.sweep(2)
        self.assertEqual([self.incident(w)["incident_id"] for w in self.workers], before)
        self.assertEqual(len(self.wakes()), 1)

    def test_missed_pickup_escalates_once_and_wakes_are_bounded(self):
        self.one_wake()
        events = self.sweep(20, step=60)
        self.restart()
        events += self.sweep(20, step=60)
        self.assertEqual(sum("escalat" in e["kind"] for e in events), 1, "GAP: escalation")
        self.assertLessEqual(len(self.wakes()), 3)  # proposed bound

    def test_uncertain_delivery_is_bounded_and_escalates_once(self):
        self.core.uncertain = True
        self.block("one", "two")
        events = self.sweep(20, step=60)
        self.restart()
        events += self.sweep(20, step=60)
        self.assertGreaterEqual(len(self.core.attempts), 1, "GAP: no delivery attempted")
        self.assertLessEqual(len(self.core.attempts), 3)  # proposed bound
        self.assertEqual(sum("escalat" in e["kind"] for e in events), 1, "GAP: escalation")

    def test_acknowledgment_survives_restart_and_stale_completion_is_rejected(self):
        self.one_wake()
        lead = self.cred()
        incident = self.incident()["incident_id"]
        self.surface("acknowledge")(lead, "one", incident)
        self.restart()
        self.sweep(2)
        self.assertEqual(len(self.wakes()), 1)
        self.assertEqual(self.incident()["delivery"], "acknowledged")
        self.assertTrue(self.incident()["next_check"])
        complete = self.surface("complete")
        self.denied("stale-incident", complete, lead, "one", "stale-id", "evidence")
        self.denied("missing-evidence", complete, lead, "one", incident, None)
        self.assertEqual(self.incident()["incident_id"], incident)
        self.denied("unverified-evidence", complete, lead, "one", incident, "claimed")
        complete(lead, "one", incident, "verified")
        self.assertIsNone(self.incident()["incident_id"])

    def test_missing_atomic_protection_sends_nothing(self):
        self.core.atomic_send = False
        self.block("one", "two")
        self.sweep(2)
        self.assertEqual(self.core.attempts, [])
        self.assertEqual(self.incident()["delivery"], "pending")

    def test_clean_exit_without_evidence_stays_open(self):
        self.block("one")
        self.sweep()
        incident = self.incident()["incident_id"]
        self.core.finish(self.address("one"))
        self.sweep(2)
        self.assertEqual(self.incident()["incident_id"], incident)


class Crash(Exception):
    pass


class Regressions(Supervision):
    def document(self):
        return self.supervisor.store.read_document("supervision.json")

    def escalations(self):
        events = self.supervisor.store.load()["events"]
        return [e for e in events if e["kind"] == "escalated"]

    def test_replacement_worker_at_same_address_is_rejected(self):
        self.one_wake()
        lead = self.cred()
        incident = self.incident()["incident_id"]
        before = self.document()
        worker = self.core.live[self.address("one")]
        self.procs.spawn(worker.pid, worker.argv)
        inspect, ack = self.supervisor.inspect, self.supervisor.acknowledge
        self.denied("identity-changed", inspect, lead, "one")
        self.denied("identity-changed", ack, lead, "one", incident)
        self.denied(
            "identity-changed", self.supervisor.complete, lead, "one", incident, "verified"
        )
        self.assertEqual(self.document(), before)

    def refused_mid_send(self, change, restore):
        self.core.before_deliver = lambda address: change(address)
        self.block("one", "two")
        self.sweep()
        self.assertEqual(len(self.core.attempts), 1, "the race was never reached")
        self.assertEqual(self.core.sent, [])
        self.assertEqual(self.incident()["delivery"], "pending")
        restore(self.address("lead"))
        self.restart()
        self.sweep(2)
        self.assertEqual(len(self.wakes()), 1)

    def test_draft_appearing_mid_send(self):
        self.refused_mid_send(
            lambda address: setattr(self.core, "draft", True),
            lambda address: setattr(self.core, "draft", False),
        )

    def test_lead_becoming_busy_mid_send(self):
        self.refused_mid_send(
            lambda address: self.core.change(address, status="working"),
            lambda address: self.core.change(address, status="done"),
        )

    def test_escalation_survives_crash_before_lifecycle_state_is_saved(self):
        self.one_wake()
        store = self.supervisor.store
        save = store.save

        def crash(data):
            if any(e["kind"] == "escalated" for e in data["events"]):
                raise Crash
            save(data)

        store.save = crash
        with self.assertRaises(Crash):
            self.sweep(step=121)
        self.assertEqual(self.escalations(), [])
        self.restart()
        events = self.sweep(3)
        self.assertEqual(sum(e["kind"] == "escalated" for e in events), 1)
        self.assertEqual(len(self.escalations()), 1)

    def test_escalation_is_not_repeated_after_crash_before_published_mark(self):
        self.one_wake()
        store = self.supervisor.store
        write = store.write_document

        def crash(name, data):
            if name == "supervision.json" and any(
                i["escalation"] and i["escalation"]["published"]
                for i in data["incidents"].values()
            ):
                raise Crash
            write(name, data)

        store.write_document = crash
        with self.assertRaises(Crash):
            self.sweep(step=121)
        self.assertEqual(len(self.escalations()), 1)
        self.restart()
        self.assertEqual([e for e in self.sweep(3) if e["kind"] == "escalated"], [])
        self.assertEqual(len(self.escalations()), 1)

    def test_unassigned_roles_get_no_incident_or_escalation(self):
        self.block("lead")
        events = self.sweep(10, step=60)
        self.assertEqual([e for e in events if e["kind"] == "escalated"], [])
        self.assertEqual(self.document()["incidents"], {})

    def test_late_ack_keeps_history_and_restores_next_check(self):
        self.one_wake()
        self.sweep(step=121)
        self.assertIsNone(self.incident()["next_check"])
        incident = self.incident()["incident_id"]
        self.supervisor.acknowledge(self.cred(), "one", incident)
        due = self.clock.now + 600
        self.restart()
        self.sweep()
        now = self.incident()
        self.assertTrue(now["escalated"])
        self.assertEqual((now["next_check"], now["next_party"]), (due, "lead"))
        self.assertEqual([e for e in self.sweep(20, step=60) if e["kind"] == "escalated"], [])
        self.assertEqual(len(self.escalations()), 1)


class A3RestingLead(Supervision):
    def test_done_lead_is_woken_and_pickup_needs_its_acknowledgment(self):
        lead = self.cred()
        self.assertEqual(self.core.live[self.address("lead")].status, "done")
        self.one_wake()
        incident = self.incident()
        self.assertEqual(incident["delivery"], "sent", "a send is not a pickup")
        self.sweep()
        self.assertEqual(self.incident()["delivery"], "sent")
        self.surface("acknowledge")(lead, "one", incident["incident_id"])
        self.assertEqual(self.incident()["delivery"], "acknowledged")
        self.restart()  # the acknowledgment is durable, and is not another send
        self.sweep(2)
        self.assertEqual(self.incident()["delivery"], "acknowledged")
        self.assertEqual(len(self.core.sent), 1)

    def test_recipient_swapped_during_send_gets_nothing(self):
        self.core.draft = True  # hold delivery so both incidents can be read first
        self.block("one", "two")
        self.sweep()
        before = {w: self.incident(w) for w in self.workers}
        self.assertEqual({i["delivery"] for i in before.values()}, {"pending"})
        old = self.address("lead")
        swapped = []

        def swap(address):
            terminal = self.core.live[address]
            self.procs.spawn(terminal.pid, terminal.argv)  # same address, pid, labels
            swapped.append(address)

        self.core.draft = False
        self.core.before_deliver = swap
        self.sweep()
        self.assertEqual(swapped, [old], "the race was never reached")
        self.assertEqual(self.core.sent, [], "delivered to the replacement")

        self.core.finish(old)  # replacement ends; a verified lead is launched
        self.restart()
        self.sweep()
        new = self.address("lead")
        self.assertNotEqual(new, old)
        self.core.change(new, status="done")
        self.assertEqual(self.core.live[new].status, "done")
        self.sweep(2)
        self.assertEqual([a for a, _ in self.core.sent], [new])
        for worker in self.workers:
            now = self.incident(worker)
            self.assertEqual(now["incident_id"], before[worker]["incident_id"])
            self.assertEqual(now["delivery"], "sent")
        self.surface("acknowledge")(self.cred(), "one", before["one"]["incident_id"])
        self.restart()
        self.assertEqual(self.incident()["delivery"], "acknowledged")

    def deferred_then_delivered(self, unsafe, safe):
        unsafe()
        self.block("one", "two")
        self.sweep(3)
        self.assertEqual(self.core.sent, [], "a wake was delivered to an unsafe recipient")
        safe()
        self.restart()  # the pending request must be durable
        self.sweep(2)
        self.assertEqual(len(self.wakes()), 1, "GAP: deferred request was not delivered")

    def test_draft_defers_and_preserves(self):
        self.deferred_then_delivered(
            lambda: setattr(self.core, "draft", True),
            lambda: setattr(self.core, "draft", False),
        )

    def test_blocked_lead_defers_and_preserves(self):
        self.deferred_then_delivered(
            lambda: self.block("lead"),
            lambda: self.core.change(self.address("lead"), status="done"),
        )

    def test_changed_recipient_identity_defers_and_preserves(self):
        address = self.address("lead")
        original = self.core.live[address]
        self.deferred_then_delivered(
            lambda: self.core.change(address, labels={**original.labels, "role": "other"}),
            lambda: self.core.change(address, labels=original.labels),
        )

    def progress_records(self):
        found = []
        for path in pathlib.Path(self.state_dir).rglob("*"):
            if path.is_file():
                try:
                    data = json.loads(path.read_text())
                except ValueError:
                    continue
                if isinstance(data, dict) and "last_success_utc" in data:
                    found.append(data)
        return found

    def test_progress_record_advances_only_on_complete_sweeps(self):
        self.sweep()
        records = self.progress_records()
        self.assertEqual(len(records), 1, "GAP: no progress record for an observer")
        first = records[0]
        self.assertEqual(
            set(first), {"schema_version", "instance_id", "sequence", "last_success_utc"}
        )
        self.assertEqual(first["schema_version"], 1)
        self.core.down = True
        self.sweep(5)
        self.assertEqual(self.progress_records(), [first])
        self.core.down = False
        self.sweep()
        self.assertGreater(self.progress_records()[0]["sequence"], first["sequence"])


class A3Observer(Case):
    """Synthetic progress records; the observer's clocks and probe are fake."""

    def setUp(self):
        super().setUp()
        self.mono = Clock()
        self.process = ("running", 1)
        self.sequence = 0
        self.record_path = pathlib.Path(self.root, "progress.json")

    def module(self):
        try:
            return importlib.import_module("agent_lifecycle.observer")
        except ModuleNotFoundError as error:
            if error.name != "agent_lifecycle.observer":
                raise
            self.fail("GAP: no independent observer")

    def utc(self, offset=0):
        stamp = datetime.datetime.fromtimestamp(
            self.clock.now + offset, datetime.timezone.utc
        )
        return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")

    def observer(self):
        return self.module().Observer(
            str(self.record_path),
            str(pathlib.Path(self.root, "observer.json")),
            monotonic=self.mono,
            utc=self.utc,
            probe=lambda: self.process,
        )

    def tick(self, seconds):
        self.clock.now += seconds
        self.mono.now += seconds

    def write(self, sequence=None, stamp=None, instance="a"):
        if sequence is None:
            self.sequence += 1
            sequence = self.sequence
        self.record_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "instance_id": instance,
                    "sequence": sequence,
                    "last_success_utc": stamp or self.utc(),
                }
            )
        )
        self.record_path.chmod(0o600)

    def healthy(self):
        observer = self.observer()
        self.write()
        observer.check()
        self.tick(30)
        self.write()
        self.assertEqual(observer.check()["status"], "healthy")
        return observer

    def stale(self):
        observer = self.healthy()
        self.tick(61)
        result = observer.check()
        self.assertEqual((result["status"], result["notify"]), ("stale", "alert"))
        return observer

    def assert_still_failed(self, result):
        self.assertNotEqual(result["status"], "healthy")
        self.assertNotEqual(result["notify"], "recovery")
        self.assertTrue(result["incident_open"])

    def test_two_missed_ticks_are_stale(self):
        observer = self.healthy()
        self.tick(30)
        self.assertEqual(observer.check()["status"], "healthy")
        self.tick(30)
        self.assertEqual(observer.check()["notify"], "alert")

    def test_observer_restart_does_not_postpone_the_alert(self):
        self.healthy()
        self.tick(59)
        restarted = self.observer()
        self.assertIsNone(restarted.check()["notify"])
        self.tick(1)
        result = self.observer().check()  # a second restart changes nothing
        self.assertEqual((result["notify"], result["sweep_age"]), ("alert", 60))

    def test_frozen_initial_record_alerts_once_across_restarts(self):
        self.write()  # never advances
        self.assertIsNone(self.observer().check()["notify"])
        for seconds in (30, 29):  # restarts at 30 and 59
            self.tick(seconds)
            result = self.observer().check()
            self.assertEqual((result["status"], result["notify"]), ("unknown", None))
        self.tick(1)
        observer = self.observer()
        self.assertEqual(observer.check()["notify"], "alert")
        self.tick(30)
        self.assertIsNone(observer.check()["notify"])
        restarted = self.observer()
        result = restarted.check()
        self.assertIsNone(result["notify"])
        self.assert_still_failed(result)
        self.write()  # a verified advance
        result = restarted.check()
        self.assertEqual((result["status"], result["notify"]), ("healthy", "recovery"))

    def test_late_record_keeps_its_own_age(self):
        observer = self.healthy()
        self.tick(57)
        self.write(stamp=self.utc(-55))
        result = observer.check()
        self.assertEqual((result["status"], result["sweep_age"]), ("healthy", 55))
        self.tick(5)
        result = observer.check()
        self.assertEqual((result["status"], result["notify"]), ("stale", "alert"))

    def test_frozen_sample_at_exactly_sixty_seconds_is_unknown(self):
        evaluate = self.module().evaluate
        sample = self.healthy().check()
        self.tick(60)
        self.assertEqual(evaluate(sample, self.utc()), "unknown")

    def test_healthy_ticks_are_silent(self):
        observer = self.healthy()
        for _ in range(4):
            self.tick(30)
            self.write()
            result = observer.check()
            self.assertEqual((result["status"], result["notify"]), ("healthy", None))

    def test_stale_after_sixty_seconds_and_alerts_once(self):
        observer = self.healthy()
        self.tick(59)
        self.assertEqual(observer.check()["status"], "healthy")
        self.tick(2)
        self.assertEqual(observer.check()["notify"], "alert")
        self.tick(30)
        result = observer.check()
        self.assertEqual((result["status"], result["notify"]), ("stale", None))
        self.assertGreaterEqual(result["sweep_age"], 91)

    def test_confirmed_exit_is_unhealthy_at_once(self):
        observer = self.healthy()
        self.process = ("exited", None)
        result = observer.check()
        self.assertEqual((result["status"], result["notify"]), ("unhealthy", "alert"))

    def test_failed_scrape_is_unknown_and_keeps_the_incident(self):
        observer = self.stale()
        self.process = None
        result = observer.check()
        self.assertEqual(result["status"], "unknown")
        self.assert_still_failed(result)

    def test_bad_or_replayed_records_never_recover(self):
        observer = self.stale()
        cases = {
            "duplicate": lambda: self.write(sequence=self.sequence),
            "regressing": lambda: self.write(sequence=1),
            "future": lambda: self.write(stamp=self.utc(3600)),
            "old time": lambda: self.write(stamp=self.utc(-3600)),
            "malformed": lambda: self.record_path.write_text("{"),
            "missing": self.record_path.unlink,
        }
        for name, damage in cases.items():
            with self.subTest(name):
                damage()
                self.tick(1)
                self.assert_still_failed(observer.check())

    def test_observer_restart_gives_no_fresh_grace(self):
        self.stale()
        restarted = self.observer()
        result = restarted.check()
        self.assertEqual(result["status"], "unknown")
        self.assert_still_failed(result)

    def test_service_restart_alone_is_not_recovery(self):
        observer = self.stale()
        self.process = ("running", 2)
        self.assert_still_failed(observer.check())

    def test_validated_advance_recovers_once(self):
        observer = self.stale()
        self.write()
        result = observer.check()
        self.assertEqual((result["status"], result["notify"]), ("healthy", "recovery"))
        self.assertFalse(result["incident_open"])
        self.tick(30)
        self.write()
        self.assertIsNone(observer.check()["notify"])

    def test_frozen_observer_sample_is_judged_unknown_from_outside(self):
        evaluate = self.module().evaluate
        sample = self.healthy().check()
        self.assertEqual(evaluate(sample, self.utc()), "healthy")
        self.tick(3600)  # the endpoint still answers with the same sample
        self.assertEqual(evaluate(sample, self.utc()), "unknown")
