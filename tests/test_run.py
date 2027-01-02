"""--run with real role.py processes, real router and scripted app-servers.

Uids, units and root ownership are simulated: every process really runs as the
test user. SYNTHETIC: the commitment broker here stands in for the bridge's;
tests/test_run_bridge.py uses the real one.
"""

import ast
import hashlib
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from agent_lifecycle import role as role_module
from agent_lifecycle import run, runtime
from agent_lifecycle.evidence import observe
from agent_lifecycle.issuer import SEEN, Issuer
from agent_lifecycle.bridge_link import (
    BridgeLink,
    BridgeUnavailable,
    NotQueued,
    serve_once,
)
from agent_lifecycle.process import Info, Processes
from agent_lifecycle.service import Peer, listen
from agent_lifecycle.supervision import Denied

from .test_issuer import protect, sources
from .test_runtime import UID, CommitmentRouter, Fixture, FakeSystem

SERVER = str(Path(__file__).with_name("scripted_role_server.py").resolve())
ROLE = str(Path(role_module.__file__).resolve())
KEY = "k" * 40
REVIEWER = UID + 3
ASKED = "Please rotate the quarterly widget."
INVOKED = "a" * 32


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def seal(key, kind, body):
    """SYNTHETIC stand-in for commitment_handoff: the kind, and no signature."""
    return {"kind": kind, "body": body}


def unseal(key, kind, message):
    if message["kind"] != kind:
        raise ValueError("wrong kind")
    return message["body"]


class Content:
    """SYNTHETIC bridge storage: the text of each request, by id."""

    def __init__(self):
        self.text = ASKED
        self.changes = {}  # fields of the reply to falsify

    def content(self, message):
        asked = unseal(None, "content", message)
        return seal(
            None, "content-reply", {**asked, "text": self.text, **self.changes}
        )


class Procs(Processes):
    """Real processes, each reported under its role's simulated uid."""

    def __init__(self, served):
        self.served = served

    def inspect(self, pid):
        info = super().inspect(pid)
        if info is None or pid not in self.served:
            return info
        return Info(start=info.start, uid=self.served[pid][0], argv=info.argv)

    def credential_uid(self, pid, uid):
        return os.getuid()


class Commitments:
    """SYNTHETIC broker and return channel, outliving runtime restarts."""

    def __init__(self):
        self.requests = {}  # request id -> deadline
        self.posts = []
        self.receipts = {}
        self.lose = False
        self.hold = False  # leave every return pending
        self.digest = sha(ASKED)  # None: a bridge that predates the digest

    def __call__(self, router, registrar, bridge, key, *, open_root, **_):
        self.router, self.registrar, self.open_root = router, registrar, open_root
        return self

    def run_once(self):
        for request_id, deadline in self.requests.items():
            grant = "g-" + request_id
            self.router.grant_root(
                grant,
                "ops",
                "slack:" + request_id,
                ["change"],
                deadline,
                registrar=self.registrar,
            )
            row = self.router._one("SELECT task_id FROM grants WHERE id=?", grant)
            if row["task_id"] is None:
                body = {"role": "ops", "authority": ["change"], "deadline": deadline}
                if self.digest:
                    body["text_sha256"] = self.digest
                self.open_root(request_id, grant, body)
        self.router.sweep()
        if not self.hold:
            self.router.deliver_returns(self, registrar=self.registrar)

    def supports(self, route):
        return True

    def send(self, route, message):
        self.posts.append(message["summary"])
        if self.lose:
            raise RuntimeError("lost reply")
        receipt = f"receipt-{len(self.posts)}"
        self.receipts[receipt] = {
            k: message[k] for k in ("task", "attempt", "route", "digest")
        }
        return receipt

    def confirm(self, receipt):
        return self.receipts.get(receipt)


class RunSystem(FakeSystem):
    def __init__(self, root, group):
        super().__init__(root, group)
        self.served = {}  # pid -> (uid, cgroup, parent)
        self.units = {}  # unit name -> what systemd is made to say instead
        self.broker_class = Commitments()

    def peer(self, connection):
        pid, uid = super().peer(connection)
        return pid, self.served[pid][0] if pid in self.served else uid

    def service(self, name, timeout):
        """SYNTHETIC systemd: this process is the broker, the newest child a role."""
        if name in self.units:
            return self.units[name]
        if name == run.BROKER_SERVICE:
            return "active", os.getpid(), INVOKED
        pids = [
            pid
            for pid, (_, unit, _parent) in self.served.items()
            if unit.endswith("/" + name)
        ]
        return ("active", pids[-1], INVOKED) if pids else ("inactive", 0, "")

    def unit(self, pid):
        return self.served[pid][1:]

    def commitments(self):
        return self.broker_class

    def handoff(self):
        return seal, unseal


@unittest.skipIf(CommitmentRouter is None, "routing commitments are not on PYTHONPATH")
class RunFixture(Fixture):
    def setUp(self):
        super().setUp()
        root_owned = self.system.root_owned
        self.system = RunSystem(self.root, self.gid)
        self.system.root_owned = root_owned
        self.system.evidence_dir = self.mkdir("evidence", 0o755)
        root_owned.add(self.system.evidence_dir)
        sources(self)
        self.system.release_dir = self.mkdir("release", 0o755)
        root_owned.add(self.system.release_dir)
        self.authorize_work()  # SYNTHETIC: the deployment's trusted service
        self.data["roles"] ={"lead": {"uid": UID}, "slacker": {"uid": UID + 1}}
        sockets = self.mkdir("sockets", 0o750)
        os.chown(sockets, -1, self.gid)
        os.chmod(sockets, 0o2750)
        self.socket = os.path.join(sockets, "roles.sock")
        role = {"cwd": "/tmp", "approval": "on-request", "sandbox": "workspace-write"}
        reviews = self.mkdir("review", 0o750)
        os.chown(reviews, -1, self.gid)
        os.chmod(reviews, 0o2750)
        self.reviews = os.path.join(reviews, "reviews.json")
        self.approving = True
        self.bridge_content = Content()
        self.run_data = {
            "version": 1,
            "codex_version": "0.180.0",
            "role_socket": self.socket,
            "bridge_socket": os.path.join(self.root, "bridge.sock"),
            "bridge_uid": UID + 2,
            "handoff_key_file": self.write("handoff.key", KEY, 0o600),
            "policy": {"ops": ["change"]},
            "roles": {"lead": role, "slacker": dict(role)},
            "review": {
                "uid": REVIEWER,
                "gid": self.gid,
                "dir": reviews,
                "socket": os.path.join(self.root, "issuer.sock"),
                "ttl": 600,
            },
        }
        self.children, self.events = [], []
        self.addCleanup(self.reap)

    def authorize_work(self, **changes):
        record = {
            "version": 1,
            "boot": Processes().boot_id(),
            "invocation": INVOKED,
            **changes,
        }
        path = self.write("release/release.json", json.dumps(record), 0o644)
        self.system.root_owned.add(path)
        return path

    def withdraw_work(self):
        os.unlink(os.path.join(self.system.release_dir, "release.json"))

    def reap(self):
        for child in self.children:
            child.kill()
            child.wait()

    def run_path(self):
        path = self.write("run.json", json.dumps(self.run_data), 0o644)
        self.system.root_owned.add(path)
        return path

    def config(self):
        return run.load(self.run_path(), self.manifest(), self.system)

    def start(self, bridge=None):
        runner = run.Runner(
            self.manifest(),
            self.config(),
            self.system,
            bridge=bridge if bridge is not None else self.bridge_content,
            emit=self.events.append,
            procs=Procs(self.system.served),
        )
        try:
            runner.open()
        except BaseException:
            runner.close()
            raise
        self.addCleanup(runner.close)
        runner.beat_every = 0.05
        runner.invocation = INVOKED
        self.runner = runner
        return runner

    def beat(self):
        """While the reviewer waits, the broker only publishes its progress."""
        time.sleep(0.05)
        self.runner._beat()

    def reviewer(self):
        """SYNTHETIC judgement: approves whatever is published. The issuer that
        writes the record and everything that checks it are real."""
        if not self.approving or not os.path.exists(self.reviews):
            return
        with open(self.reviews, encoding="utf-8") as handle:
            waiting = json.load(handle)
        issuer = Issuer(self.manifest(), self.config(), self.system, pause=self.beat)
        for digest, entry in waiting.items():
            protect(self, entry["binding"])
            seen = observe(self.system, entry["binding"], time.time())
            try:
                reference = issuer.issue(
                    REVIEWER,
                    digest,
                    entry["binding"],
                    {k: seen[k] for k in SEEN},
                )
            except Denied as denial:  # used since it was read above
                self.assertEqual(denial.reason, "stale-review")
                continue
            self.system.root_owned.add(
                os.path.join(self.system.evidence_dir, reference + ".json")
            )

    def role(self, name, mode="ok", uid=None, unit=None, parent=1):
        arguments = [sys.executable, "-B", SERVER, mode, self.log_path(name)]
        if name == "lead":
            arguments.append("slacker")
        child = subprocess.Popen(
            [sys.executable, "-ISB", ROLE, self.socket, *arguments], cwd=self.root
        )
        self.children.append(child)
        self.system.served[child.pid] = (
            uid or self.data["roles"][name]["uid"],
            unit or run.UNIT.format(name),
            parent,
        )
        return child

    def log_path(self, name):
        return os.path.join(self.root, f"{name}.log")

    def log(self, name, kind):
        with open(self.log_path(name), encoding="utf-8") as handle:
            entries = [json.loads(line) for line in handle]
        return [entry[kind] for entry in entries if kind in entry]

    def turns(self, name):
        return [
            m["params"]["input"][0]["text"]
            for m in self.log(name, "received")
            if m.get("method") == "turn/start"
        ]

    def drive(self, runner, done, what):
        end = time.monotonic() + 30
        while time.monotonic() < end:
            report = runner.tick()
            runner.serve(0.05)
            self.reviewer()
            if done():
                return report
        self.fail(f"{what}: {report} {self.events}")

    def settle(self, runner, ticks=10):
        for _ in range(ticks):
            report = runner.tick()
            runner.serve(0.05)
        return report

    def ready(self, runner, *names):
        self.drive(
            runner,
            lambda: all(runner.host.broker.still_ready(n) for n in names),
            "never ready",
        )

    def both(self, runner):
        children = self.role("lead"), self.role("slacker")
        self.ready(runner, "lead", "slacker")
        return children

    def request(self):
        self.system.broker_class.requests["Ev1"] = time.time() + 3600

    def finish(self, runner):
        """Until the return has reached the state this case is about, not merely
        until the task is verified, which comes before any send."""
        broker = self.system.broker_class
        status, posts = (
            ("pending", 0)
            if broker.hold
            else ("uncertain" if broker.lose else "delivered", 1)
        )
        self.request()
        self.drive(
            runner,
            lambda: runner.host.router.return_status(1) == status,
            f"return never {status}",
        )
        self.assertEqual(len(broker.posts), posts)

    def rows(self):
        db = sqlite3.connect(os.path.join(self.state, "tasks.db"))
        try:
            return {
                table: db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                for table in ("agents", "credentials", "tasks", "attempts", "inbox")
            }
        finally:
            db.close()


class RunTest(RunFixture):
    def test_root_pickup_completion_and_return(self):
        runner = self.start()
        runner.launcher.spawn = lambda *a, **k: self.fail("the broker spawned")
        self.both(runner)
        self.finish(runner)
        broker = self.system.broker_class
        self.assertEqual(broker.posts, ["Completed and verified."])
        self.assertEqual(runner.host.router.return_status(1), "delivered")
        for name in ("lead", "slacker"):
            answers = self.log(name, "answer")
            self.assertTrue(all(a["ok"] for a in answers), answers)
        self.assertEqual(
            [r["kind"] for r in runner.host.router.show(1)["reports"]],
            ["ack", "complete"],
        )
        self.settle(runner)
        self.assertEqual(len(broker.posts), 1)

    def test_only_the_units_main_process_is_admitted(self):
        runner = self.start()
        cases = (
            ({"uid": UID + 50}, "unknown-uid"),
            ({"unit": "/user.slice/other.service"}, "not-the-role-unit"),
            ({"parent": 4242}, "not-the-role-unit"),
        )
        for changes, reason in cases:
            child = self.role("lead", **changes)
            self.drive(runner, lambda: child.poll() is not None, reason)
            self.assertEqual(self.events[-1]["reason"], reason)
        self.assertEqual(runner.launcher.channels, {})

    def test_an_occupied_role_is_refused_and_undisturbed(self):
        runner = self.start()
        first = self.role("lead")
        self.ready(runner, "lead")
        second = self.role("lead")
        self.drive(runner, lambda: second.poll() is not None, "second stayed")
        self.assertIn("role-occupied", [e.get("reason") for e in self.events])
        self.assertIsNone(first.poll())
        self.assertTrue(runner.host.broker.still_ready("lead"))
        self.assertEqual(runner.launcher.channels["lead"].process["pid"], first.pid)

    def test_an_ended_role_loses_authority_and_is_not_replaced(self):
        runner = self.start()
        runner.launcher.spawn = lambda *a, **k: self.fail("the broker spawned")
        child = self.role("slacker")
        self.ready(runner, "slacker")
        child.kill()
        child.wait()
        report = self.settle(runner)
        self.assertEqual(report["connected"], [])
        self.assertIsNone(runner.host.identity.current("slacker"))
        self.assertFalse(runner.host.broker.still_ready("slacker"))
        self.assertEqual(len(self.children), 1)

    def test_a_held_prompt_and_a_draft_are_left_alone(self):
        runner = self.start()
        self.role("lead", mode="prompt")
        self.drive(runner, lambda: runner.launcher.held_prompts("lead"), "no prompt")
        runner.launcher.set_draft("lead", "half a thought")
        report = self.settle(runner)
        self.assertEqual(report["held"], {"lead": 1})
        self.assertEqual(len(self.turns("lead")), 1)
        replies = [m for m in self.log("lead", "received") if "method" not in m]
        self.assertEqual(replies, [])
        runner.close()
        again = self.start()
        self.assertEqual(again.launcher.draft("lead"), "half a thought")

    def test_an_unanswered_root_request_is_asked_once(self):
        runner = self.start()
        self.role("lead", mode="ignore-root")
        self.role("slacker")
        self.ready(runner, "lead", "slacker")
        self.request()
        report = self.settle(runner, 20)
        self.assertEqual(sum("record_root" in t for t in self.turns("lead")), 1)
        self.assertEqual(report["awaiting_root"], ["Ev1"])
        self.assertEqual(runner.host.router.list_tasks(), [])

    def test_no_work_starts_until_every_role_is_ready(self):
        runner = self.start()
        lead = self.role("lead")
        self.ready(runner, "lead")
        self.request()
        report = self.settle(runner, 20)
        self.assertFalse(report["released"])
        self.assertNotIn("failed", report)
        self.assertEqual(report["awaiting_root"], [])
        self.assertEqual(runner.host.router.list_tasks(), [])
        self.assertEqual(len(self.turns("lead")), 1)  # only the ready request
        answer = runner.launcher.service.handle(
            Peer(lead.pid, UID), {"op": "record_root", "args": {"request_id": "Ev1"}}
        )
        self.assertEqual(answer, {"ok": False, "reason": "work-not-released"})
        self.role("slacker")
        self.finish(runner)
        self.assertTrue(self.settle(runner)["released"])

    def test_only_a_ready_receiving_lead_records_a_root(self):
        runner = self.start()
        self.both(runner)
        self.settle(runner)  # a sweep that recovered
        runner.offers = {
            "Ev1": (
                "g-Ev1",
                {"role": "ops", "authority": ["change"], "deadline": time.time() + 60},
            )
        }
        pid = runner.launcher.channels["slacker"].process["pid"]
        for peer, reason in (
            (Peer(pid, UID + 1), "not-lead"),
            (Peer(pid, UID), "unverified-requester"),
        ):
            answer = runner.launcher.service.handle(
                peer, {"op": "record_root", "args": {"request_id": "Ev1"}}
            )
            self.assertEqual(answer, {"ok": False, "reason": reason})
        self.assertEqual(runner.host.router.list_tasks(), [])

    def test_restart_keeps_identities_and_repeats_nothing(self):
        runner = self.start()
        children = self.both(runner)
        self.system.broker_class.lose = True
        self.finish(runner)
        agents = self.rows()["agents"]
        generations = {row[0]: row[2] for row in agents}
        runner.close()
        for child in children:
            child.wait(10)  # closing the channel ends the server; nothing kills it
        again = self.start()
        self.both(again)
        self.settle(again)
        self.assertEqual({r[0]: r[2] for r in self.rows()["agents"]}, generations)
        self.assertEqual(again.host.router.return_status(1), "uncertain")
        self.assertEqual(len(self.system.broker_class.posts), 1)
        self.assertEqual(len(again.host.router.list_tasks()), 1)
        self.assertEqual(sum("record_root" in t for t in self.turns("lead")), 1)

    def test_rollback_leaves_an_uncertain_return_alone(self):
        self.system.broker_class.lose = True
        self.rolled_back("uncertain", 1)

    def test_rollback_leaves_a_pending_return_unsent(self):
        self.system.broker_class.hold = True
        self.rolled_back("pending", 0)

    def rolled_back(self, status, posts):
        runner = self.start()
        children = self.both(runner)
        self.finish(runner)
        runner.close()
        for child in children:
            child.wait(10)
        before = self.rows()
        shadow = runtime.Shadow(self.manifest(), self.system)
        self.addCleanup(shadow.close)
        shadow.open()
        for _ in range(2):
            report = shadow.tick()
        self.assertEqual(report["returns"], [{"task_id": 1, "status": status}])
        self.assertEqual(self.rows(), before)
        self.assertEqual(len(self.system.broker_class.posts), posts)
        shadow.close()
        self.start()  # and forward again, on the same state


class ReleaseTest(RunFixture):
    def held(self, runner):
        """Settle, and show that nothing of the production queue was touched."""
        self.system.broker_class.run_once = lambda: self.fail("the queue was read")
        runner.host.broker.pump = lambda: self.fail("dispatched")
        report = self.settle(runner, 10)
        del self.system.broker_class.run_once, runner.host.broker.pump
        self.assertNotIn("failed", report)
        self.assertFalse(report["released"])
        self.assertEqual(runner.host.router.list_tasks(), [])

    def test_ready_roles_do_no_work_without_a_release(self):
        self.withdraw_work()
        runner = self.start()
        lead, _ = self.both(runner)
        self.request()
        self.held(runner)
        self.assertEqual(len(self.turns("lead")), 1)
        peer = Peer(lead.pid, UID)
        for op, args in (("record_root", {"request_id": "Ev1"}), ("inbox", {})):
            answer = runner.launcher.service.handle(peer, {"op": op, "args": args})
            self.assertEqual(answer, {"ok": False, "reason": "work-not-released"})
        self.authorize_work()
        self.finish(runner)

    def test_a_wrong_or_untrusted_release_is_no_release(self):
        runner = self.start()
        self.both(runner)
        for changes in (
            {"boot": "another-boot"},
            {"invocation": "b" * 32},
            {"version": True},
            {"version": 2},
            {"extra": 1},
        ):
            with self.subTest(changes=changes):
                self.authorize_work(**changes)
                self.assertFalse(runner.gate_open())
        path = self.authorize_work()
        os.chmod(path, 0o664)
        self.assertFalse(runner.gate_open())
        os.chmod(path, 0o644)
        self.system.root_owned.remove(path)  # as a role or the broker would own it
        self.assertFalse(runner.gate_open())
        self.system.root_owned.add(path)
        self.assertTrue(runner.gate_open())
        self.withdraw_work()
        self.assertFalse(runner.gate_open())

    def test_a_restarted_broker_needs_a_fresh_release(self):
        runner = self.start()
        children = self.both(runner)
        self.assertTrue(runner.gate_open())
        runner.close()
        for child in children:
            child.wait(10)
        again = self.start()
        again.invocation = "b" * 32  # what systemd gives the next start
        self.both(again)
        self.request()
        self.held(again)
        self.authorize_work(invocation="b" * 32)
        self.finish(again)

    def test_a_release_does_not_cover_a_lost_role(self):
        self.withdraw_work()
        runner = self.start()
        _, worker = self.both(runner)
        worker.kill()
        worker.wait()
        self.settle(runner)
        self.authorize_work()
        self.request()
        self.held(runner)
        self.role("slacker")
        self.finish(runner)

    def test_a_replacement_closes_the_gate_until_it_is_ready(self):
        runner = self.start()
        _, worker = self.both(runner)
        self.assertTrue(runner.gate_open())
        worker.kill()
        worker.wait()
        self.settle(runner)
        self.assertTrue(runner.gate_open())  # a loss is supervision's to handle
        self.role("slacker", mode="prompt")  # connects, and never says ready
        self.drive(
            runner, lambda: "slacker" in runner.launcher.channels, "never connected"
        )
        self.request()
        self.held(runner)

    def parked(self, runner):
        """An authorized assignment to a ready, idle worker, not yet claimed."""
        runner.host.broker.pump = lambda: None  # held back until the case is set
        self.role("lead")
        self.role("slacker", mode="no-ack")
        self.ready(runner, "lead", "slacker")
        self.request()
        self.drive(
            runner,
            lambda: runner.host.router.list_tasks()
            and runner.host.router.show(1)["assignee"] == "slacker",
            "never assigned",
        )
        self.settle(runner)
        del runner.host.broker.pump
        self.assertEqual(runner.host.router.show(1)["state"], "parked")
        self.assertEqual(runner.host.router.show(1)["attempts"], [])

    def slacker(self, runner):
        return tuple(
            runner.host.router._one(
                "SELECT status, reserved_by FROM agents WHERE name='slacker'"
            )
        )

    def restarted_unreleased(self, runner):
        runner.close()
        for child in self.children:
            child.wait(10)
        self.withdraw_work()
        again = self.start()
        self.role("lead")
        self.role("slacker", mode="no-ack")
        self.ready(again, "lead", "slacker")
        self.settle(again)
        return again

    def test_a_fresh_ready_keeps_work_claimed_before_a_restart(self):
        runner = self.start()
        self.parked(runner)
        self.assertIsNotNone(runner.host.router.claim(1))
        attempt = runner.host.router.show(1)["attempt_id"]
        self.assertEqual(self.slacker(runner), ("busy", attempt))

        again = self.restarted_unreleased(runner)
        self.assertEqual(again.host.router.show(1)["state"], "claimed")
        self.assertEqual(self.slacker(again), ("busy", attempt))

        self.authorize_work()
        router = again.host.router
        router.clock = lambda: time.time() + 31  # past the abandoned claim's lease
        self.drive(
            again, lambda: router.show(1)["state"] == "delivered", "never recovered"
        )
        self.assertEqual(
            [a["outcome"] for a in router.show(1)["attempts"]],
            ["not_delivered", "delivered"],
        )

    def test_a_send_cut_off_by_a_restart_does_not_strand_its_worker(self):
        class Crash(BaseException):
            pass

        class Transport:
            def send(self, recipient, envelope):
                raise Crash

        runner = self.start()
        self.parked(runner)
        token = runner.host.router.claim(1)
        with self.assertRaises(Crash):
            runner.host.router.send(1, token, Transport())
        attempt = runner.host.router.show(1)["attempt_id"]

        again = self.restarted_unreleased(runner)
        self.assertEqual(again.host.router.show(1)["state"], "sending")
        self.assertEqual(self.slacker(again), ("busy", attempt))

        self.authorize_work()
        router = again.host.router
        router.clock = lambda: time.time() + 31
        self.settle(again)
        self.assertEqual(router.show(1)["state"], "uncertain")
        self.assertEqual(self.slacker(again), ("idle", None))
        self.assertEqual(len(router.show(1)["attempts"]), 1)  # never resent

    def test_failed_recovery_dispatches_nothing_until_it_succeeds(self):
        runner = self.start()
        self.parked(runner)

        def failing():
            raise RuntimeError("injected")

        self.system.broker_class.run_once = failing
        for _ in range(5):
            report = runner.tick()
            runner.serve(0.05)
            self.assertEqual(report["failed"], ["recovery:RuntimeError"])
            self.assertEqual(runner.host.router.show(1)["state"], "parked")
            self.assertEqual(runner.host.router.show(1)["attempts"], [])
        del self.system.broker_class.run_once
        self.assertNotIn("failed", runner.tick())
        self.assertEqual(runner.host.router.show(1)["state"], "delivered")
        self.assertEqual(len(runner.host.router.show(1)["attempts"]), 1)

    def calls(self):
        db = sqlite3.connect(os.path.join(self.state, "calls.db"))
        try:
            return (
                db.execute("SELECT role, tool, status FROM calls ORDER BY role").fetchall(),
                db.execute("SELECT role, key FROM asks").fetchall(),
            )
        finally:
            db.close()

    def test_an_offer_from_a_failed_recovery_moves_nothing(self):
        runner = self.start()
        self.role("lead")
        self.role("slacker", mode="no-ack")
        self.ready(runner, "lead", "slacker")
        self.settle(runner)
        broker = self.system.broker_class
        original, offered = broker.run_once, []

        def offering_then_failing():
            original()
            offered.append(list(runner.offers))
            raise RuntimeError("injected")

        self.request()
        broker.run_once = offering_then_failing
        runner.tick()  # its first serve() still belongs to the sweep before
        monitor = Path(self.feed, run.MONITOR)
        monitor.unlink()
        beats, before = runner.beats, self.calls()
        for _ in range(5):
            runner.beat_due = 0
            report = runner.tick()
            runner.serve(0.05)
            self.assertEqual(report["failed"], ["recovery:RuntimeError"])
        self.assertEqual(offered[-1], ["Ev1"])
        self.assertEqual((runner.offers, report["awaiting_root"]), ({}, []))
        self.assertEqual((runner.beats, monitor.exists()), (beats, False))
        self.assertEqual(runner.host.router.list_tasks(), [])
        self.assertEqual(len(self.turns("lead")), 1)  # only the ready request
        pid = runner.launcher.channels["lead"].process["pid"]
        for op, args in (("record_root", {"request_id": "Ev1"}), ("inbox", {})):
            answer = runner.launcher.service.handle(
                Peer(pid, UID), {"op": op, "args": args}
            )
            self.assertEqual(answer, {"ok": False, "reason": "not-recovered"})
        self.assertEqual(self.calls(), before)

        broker.run_once = original
        self.drive(
            runner,
            lambda: runner.host.router.list_tasks()
            and runner.host.router.show(1)["state"] == "delivered",
            "never delivered",
        )
        self.settle(runner)
        self.assertEqual(len(runner.host.router.list_tasks()), 1)
        self.assertEqual(len(runner.host.router.show(1)["attempts"]), 1)
        self.assertEqual(sum("record_root" in t for t in self.turns("lead")), 1)

    def test_a_queued_call_is_refused_unrecorded_while_recovery_fails(self):
        def failing():
            raise RuntimeError("injected")

        self.system.broker_class.run_once = failing
        runner = self.start()
        self.role("slacker")
        self.ready(runner, "slacker")
        self.role("lead", mode="early")
        self.ready(runner, "lead", "slacker")  # the handshake is never held
        self.drive(runner, lambda: len(self.log("lead", "answer")) == 2, "no inbox")
        self.assertEqual(
            self.log("lead", "answer")[1], {"ok": False, "reason": "not-recovered"}
        )
        self.assertEqual(
            self.calls(),
            ([("lead", "ready", "done"), ("slacker", "ready", "done")], []),
        )

    def queue_inbox(self, runner, key):
        """A lead's inbox call received and not yet run. Returns its answers so far."""
        answers = len(self.log("lead", "answer"))
        self.assertEqual(
            runner.launcher.ask("lead", key, "A stalled lead: synthetic probe."), "sent"
        )
        channel = runner.launcher.channels["lead"]
        end = time.monotonic() + 10
        while not channel.calls and time.monotonic() < end:
            channel.drain()  # queues it, and runs nothing
            time.sleep(0.01)
        self.assertEqual([call[1]["tool"] for call in channel.calls], ["inbox"])
        return answers

    def test_a_call_queued_at_sweep_entry_waits_for_that_sweeps_recovery(self):
        runner = self.start()
        self.both(runner)
        self.settle(runner)
        self.assertTrue(runner.recovered)  # the sweep before succeeded
        broker = self.system.broker_class
        original, handle = broker.run_once, runner.launcher.service.handle
        order, failing = [], [True]

        def recovery():
            order.append("recovery")
            original()
            if failing:
                raise RuntimeError("injected")

        def handled(peer, request):
            order.append(request["op"])
            return handle(peer, request)

        broker.run_once, runner.launcher.service.handle = recovery, handled

        answers = self.queue_inbox(runner, "probe-1")
        self.assertEqual(runner.tick()["failed"], ["recovery:RuntimeError"])
        self.drive(
            runner, lambda: len(self.log("lead", "answer")) > answers, "no answer"
        )
        self.assertEqual(
            self.log("lead", "answer")[-1], {"ok": False, "reason": "not-recovered"}
        )
        self.assertNotIn("inbox", order)
        self.assertNotIn("inbox", [tool for _, tool, _ in self.calls()[0]])

        failing.clear()
        self.settle(runner)
        answers = self.queue_inbox(runner, "probe-2")
        order.clear()
        self.assertNotIn("failed", runner.tick())
        self.assertEqual(order, ["recovery", "inbox"])
        self.drive(
            runner, lambda: len(self.log("lead", "answer")) > answers, "no answer"
        )
        self.assertTrue(self.log("lead", "answer")[-1]["ok"])
        self.assertIn(("lead", "inbox", "done"), self.calls()[0])

    def test_a_release_withdrawn_mid_sweep_stops_the_rest_of_it(self):
        runner = self.start()
        self.parked(runner)
        announce = runner._announce

        def withdrawing():
            self.withdraw_work()  # after this sweep's recovery succeeded
            announce()

        def untouched():
            self.fail("work after the release was withdrawn")

        runner._announce = withdrawing
        runner._incidents = runner._watch_leads = runner._beat = untouched
        runner._ask = untouched
        report = runner.tick()
        self.assertNotIn("failed", report)
        self.assertFalse(report["released"])
        self.assertEqual(report["awaiting_root"], [])
        self.assertEqual(runner.host.router.show(1)["attempts"], [])
        del runner._incidents, runner._watch_leads, runner._beat, runner._ask
        runner._announce = announce
        self.authorize_work()
        runner.tick()
        self.assertEqual(runner.host.router.show(1)["state"], "delivered")
        self.assertEqual(len(runner.host.router.show(1)["attempts"]), 1)

    def test_a_release_granted_mid_sweep_waits_for_the_next_recovery(self):
        runner = self.start()
        self.parked(runner)
        self.withdraw_work()
        recovered, run_once = [], self.system.broker_class.run_once

        def counted():
            recovered.append(1)
            run_once()

        announce = runner._announce

        def granting():
            self.authorize_work()  # after this sweep's recovery was skipped
            announce()

        self.system.broker_class.run_once = counted
        runner._announce = granting
        report = runner.tick()
        self.assertTrue(report["released"])
        self.assertEqual(recovered, [])
        self.assertEqual(runner.host.router.show(1)["attempts"], [])
        runner._announce = announce
        runner.tick()
        self.assertEqual(recovered, [1])
        self.assertEqual(runner.host.router.show(1)["state"], "delivered")

    def test_a_tool_asked_before_release_is_denied_and_not_recorded(self):
        self.withdraw_work()
        runner = self.start()
        self.role("lead", mode="early")
        self.role("slacker")
        self.ready(runner, "lead", "slacker")
        self.drive(runner, lambda: len(self.log("lead", "answer")) == 2, "no inbox")
        self.assertEqual(
            self.log("lead", "answer")[1], {"ok": False, "reason": "work-not-released"}
        )
        db = sqlite3.connect(os.path.join(self.state, "calls.db"))
        try:
            calls = db.execute("SELECT role, tool, status FROM calls ORDER BY role")
            self.assertEqual(
                calls.fetchall(),
                [("lead", "ready", "done"), ("slacker", "ready", "done")],
            )
        finally:
            db.close()
        for name in ("lead", "slacker"):
            self.assertTrue(runner.host.broker.still_ready(name))
        self.authorize_work()
        self.finish(runner)

    def test_the_readiness_check_releases_nothing(self):
        self.withdraw_work()
        runner = self.start()
        self.both(runner)
        runner._readiness()
        self.assertFalse(runner.gate_open())
        self.assertEqual(os.listdir(self.system.release_dir), [])


class ReviewTest(RunFixture):
    def claimed(self):
        """A worker that has asked for review, which nobody has given."""
        self.approving = False
        runner = self.start()
        self.both(runner)
        self.request()
        self.drive(
            runner,
            lambda: os.path.exists(self.reviews)
            and os.path.getsize(self.reviews) > 2,
            "nothing to review",
        )
        return runner

    def call(self, runner, role, op, **args):
        pid = runner.launcher.channels[role].process["pid"]
        peer = Peer(pid, self.data["roles"][role]["uid"])
        return runner.launcher.service.handle(peer, {"op": op, "args": args})

    def test_without_the_reviewer_nothing_completes(self):
        runner = self.claimed()
        report = self.settle(runner, 20)
        self.assertEqual(runner.host.router.show(1)["state"], "acked")
        self.assertEqual(self.system.broker_class.posts, [])
        self.assertEqual(os.listdir(self.system.evidence_dir), [])
        self.assertEqual(len(report["awaiting_review"]), 1)
        self.assertEqual(os.stat(self.reviews).st_mode & 0o777, 0o640)
        self.assertEqual(
            self.call(runner, "slacker", "review", task_id=1)["result"]["status"],
            "pending",
        )

    def test_progress_names_the_publication_and_stops_with_the_broker(self):
        runner = self.claimed()
        path = os.path.join(os.path.dirname(self.reviews), "reviews-progress.json")

        def progress():
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)

        def published():
            with open(self.reviews, "rb") as handle:
                return hashlib.sha256(handle.read()).hexdigest()

        first = progress()
        self.settle(runner)
        later = progress()
        self.assertEqual(later["instance"], first["instance"])
        self.assertGreater(later["sequence"], first["sequence"])
        self.assertEqual(later["reviews_sha256"], published())
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        # A publication that cannot be derived stops the sequence.
        runner._publish = lambda: 1 / 0
        stuck = progress()
        self.settle(runner)
        self.assertEqual(progress(), stuck)
        runner.close()
        self.assertEqual(progress(), stuck)
        for child in self.children:
            child.wait(10)
        self.withdraw_work()
        publication = Path(self.reviews).read_bytes()

        def untouched(broker):
            self.settle(broker)
            self.assertEqual(progress(), stuck)
            self.assertEqual(Path(self.reviews).read_bytes(), publication)

        again = self.start()
        untouched(again)  # restarted, with no roles
        self.both(again)
        untouched(again)  # every role ready, and no release
        self.authorize_work()
        self.settle(again)
        fresh = progress()
        self.assertNotEqual(fresh["instance"], first["instance"])
        self.settle(again)
        latest = progress()
        self.assertEqual(latest["instance"], fresh["instance"])
        self.assertGreater(latest["sequence"], fresh["sequence"])
        self.assertEqual(latest["reviews_sha256"], published())

    def dump(self):
        db = sqlite3.connect(os.path.join(self.state, "tasks.db"))
        try:
            names = db.execute("SELECT name FROM sqlite_master WHERE type='table'")
            return {
                table: db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                for (table,) in names.fetchall()
            }
        finally:
            db.close()

    def test_unreleased_ticks_leave_acked_work_untouched(self):
        self.unreleased_leaves(self.claimed(), "acked")

    def test_unreleased_ticks_leave_unacknowledged_work_untouched(self):
        runner = self.start()
        self.role("lead")
        self.role("slacker", mode="no-ack")
        self.ready(runner, "lead", "slacker")
        self.request()
        self.drive(
            runner,
            lambda: runner.host.router.list_tasks()
            and runner.host.router.show(1)["state"] == "delivered",
            "never delivered",
        )
        self.settle(runner)
        self.unreleased_leaves(runner, "delivered")

    def unreleased_leaves(self, runner, state):
        """Restart over orphaned work in `state`: nothing moves until released."""
        self.assertEqual(runner.host.router.show(1)["state"], state)
        runner.close()
        for child in self.children:
            child.wait(10)
        self.withdraw_work()
        monitor = Path(self.manifest().export_dir, run.MONITOR)
        seen = monitor.read_bytes()
        before = self.dump()

        again = self.start()
        again.stall_after = 0  # any watching at all would raise at once
        report = again.tick()  # the first sweep, before any role connects
        self.assertNotIn("failed", report)
        self.assertEqual(self.dump(), before)

        self.both(again)
        report = self.settle(again, 20)
        self.assertNotIn("failed", report)
        self.assertFalse(report["released"])
        self.assertEqual((report["returns"], report["incidents"]), ([], []))
        after = self.dump()
        # A role's own status is identity metadata; its generation must not move.
        identities = [row[:3] for row in after.pop("agents")]
        self.assertEqual(identities, [row[:3] for row in before.pop("agents")])
        self.assertEqual(after, before)
        self.assertFalse(os.path.exists(os.path.join(self.state, "incidents.json")))
        self.assertEqual(monitor.read_bytes(), seen)

        self.authorize_work()
        report = self.settle(again, 20)
        self.assertTrue(report["released"])
        self.assertEqual(report["incidents"], ["slacker"])
        supervised = self.dump()
        self.assertEqual(len(supervised["correlations"]), 1)
        self.assertTrue(supervised["stalls"])
        self.assertGreater(len(supervised["escalations"]), len(before["escalations"]))
        self.assertEqual(again.host.router.show(1)["state"], state)

    def test_one_sweep_watches_leads_and_beats_each_despite_the_other(self):
        runner = self.claimed()
        progress = os.path.join(os.path.dirname(self.reviews), run.BEAT)
        monitor = os.path.join(self.manifest().export_dir, run.MONITOR)
        runner.beat_every = 3600  # so that only the sweep's own step beats

        def sweep():
            with open(progress, encoding="utf-8") as handle:
                before = json.load(handle)["sequence"]
            if os.path.exists(monitor):
                os.unlink(monitor)
            runner.beat_due = float("inf")
            report = runner.tick()
            with open(progress, encoding="utf-8") as handle:
                after = json.load(handle)
            with open(self.reviews, "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            self.assertEqual(after["reviews_sha256"], digest)
            return report, after["sequence"] - before

        report, beats = sweep()
        self.assertNotIn("failed", report)
        self.assertEqual((beats, os.path.exists(monitor)), (1, True))

        runner._watch_leads = lambda: 1 / 0
        report, beats = sweep()
        self.assertEqual(report["failed"], ["leads:ZeroDivisionError"])
        self.assertEqual((beats, os.path.exists(monitor)), (1, False))

        del runner._watch_leads
        runner._beat = lambda: 1 / 0
        report, beats = sweep()
        self.assertEqual(report["failed"], ["review:ZeroDivisionError"])
        self.assertEqual((beats, os.path.exists(monitor)), (0, True))

    def test_approval_after_a_restart_does_not_revive_the_old_process(self):
        runner = self.claimed()
        runner.close()
        for child in self.children:
            child.wait(10)
        self.approving = True
        again = self.start()
        self.both(again)
        self.reviewer()
        self.settle(again, 20)
        self.assertTrue(self.call(again, "lead", "content", task_id=1)["ok"])
        self.assertFalse(self.call(again, "slacker", "content", task_id=1)["ok"])
        self.assertEqual(again.host.router.show(1)["state"], "acked")
        self.assertEqual(self.system.broker_class.posts, [])

    def test_content_goes_to_the_lead_and_the_current_assignee(self):
        runner = self.claimed()
        for role in ("lead", "slacker"):
            answer = self.call(runner, role, "content", task_id=1)
            self.assertEqual(answer["result"], {"task_id": 1, "text": ASKED})
        revision = runner.host.router.show(1)["revision"]
        self.assertTrue(
            self.call(
                runner,
                "lead",
                "assign",
                task_id=1,
                revision=revision,
                assignee="slacker",
            )["ok"]
        )
        self.assertFalse(self.call(runner, "slacker", "content", task_id=1)["ok"])

    def test_altered_crossed_and_incompatible_content_is_refused(self):
        runner = self.claimed()
        bridge = self.bridge_content
        for changes in (
            {"text": ASKED + " and more"},
            {"task": 2},
            {"task": True},
            {"request_id": "Ev2"},
            {"extra": 1},
        ):
            with self.subTest(changes=changes):
                bridge.changes = changes
                answer = self.call(runner, "lead", "content", task_id=1)
                self.assertEqual(answer, {"ok": False, "reason": "no-content"})
        for broken in (lambda m: {"kind": "handoff", "body": {}}, None):
            bridge.content = broken  # the wrong kind, and a bridge without it
            answer = self.call(runner, "lead", "content", task_id=1)
            self.assertEqual(answer, {"ok": False, "reason": "refused"})

    def test_a_handoff_without_a_digest_is_not_offered(self):
        self.system.broker_class.digest = None
        runner = self.start()
        self.both(runner)
        self.request()
        self.assertEqual(self.settle(runner)["awaiting_root"], [])
        self.assertEqual(runner.host.router.list_tasks(), [])

    ECHOES = (
        ASKED,
        "the quarterly widget",  # part of it
        "Please rotate\nthe quarterly\nwidget.",
        " Please   rotate the\tquarterly  widget. ",
        "An outcome of the agent's own wording.",
        "ev-" + "0" * 32 + ":quarterly",
    )

    def kept(self, runner):
        """Everything the run has written down or reported, as text."""
        seen = [json.dumps(self.events), json.dumps(self.settle(runner))]
        for directory in (
            self.state,
            os.path.dirname(self.reviews),
            self.system.evidence_dir,
        ):
            for name in os.listdir(directory):
                with open(os.path.join(directory, name), "rb") as handle:
                    seen.append(handle.read().decode("latin-1"))
        return "".join(seen)

    def assert_no_words(self, runner):
        seen = self.kept(runner)
        for words in (*self.ECHOES, "quarterly"):
            self.assertNotIn(words, seen)
            self.assertNotIn(json.dumps(words)[1:-1], seen)

    def test_no_argument_carries_words_before_approval(self):
        runner = self.claimed()
        task = runner.host.router.show(1)
        at = {"task_id": 1, "revision": task["revision"]}
        report = {**at, "attempt_id": task["attempt_id"]}
        before = self.rows()
        with open(self.reviews, "rb") as handle:
            published = handle.read()
        for words in self.ECHOES:
            calls = [
                ("slacker", "request_review", {"task_id": 1, "status": words}),
                ("slacker", "request_review", {"task_id": 1, "text": words}),
                ("lead", "authorize", {**at, "note": words}),
                ("lead", "close", {**at, "evidence": words}),
                ("lead", "close", {**at, "evidence": words, "summary": words}),
                ("lead", "assign", {**at, "assignee": words}),
                ("lead", "record_root", {"request_id": words}),
                ("slacker", "pickup", {"incident_id": words, "attempt_id": 1}),
            ]
            for kind in ("ack", "blocked", "complete", words):
                given = {**report, "kind": kind, "evidence": words}
                calls.append(("slacker", "report", given))
            empty = {**report, "kind": "ack", "evidence": ""}
            calls.append(("slacker", "report", {**empty, "report_key": words}))
            for role, op, args in calls:
                with self.subTest(op=op, words=words):
                    self.assertFalse(self.call(runner, role, op, **args)["ok"])
            self.assertFalse(
                runner.launcher.service.screen("pickup", {"incident_id": words})
            )
        self.assertEqual(self.rows(), before)
        with open(self.reviews, "rb") as handle:
            self.assertEqual(handle.read(), published)
        self.assert_no_words(runner)

    def test_echoes_through_the_tools_are_not_written(self):
        runner = self.start()
        self.role("lead")
        self.role("slacker", mode="echo")
        self.ready(runner, "lead", "slacker")
        self.request()
        self.drive(
            runner,
            lambda: len(self.log("slacker", "answer")) >= 6,
            "never echoed",
        )
        answers = self.log("slacker", "answer")[-3:]
        self.assertFalse(any(answer["ok"] for answer in answers), answers)
        self.assert_no_words(runner)

    def test_operations_outside_the_tools_are_refused(self):
        runner = self.claimed()
        for op in ("open", "depend", "satisfy", "ask", "waive", "commitment"):
            answer = self.call(runner, "lead", op, task_id=1)
            self.assertEqual(answer, {"ok": False, "reason": "unknown-operation"})

    def test_a_forged_reference_changes_nothing(self):
        runner = self.claimed()
        task = runner.host.router.show(1)
        forged = "ev-" + "f" * 32 + ":" + sha("forged")
        before = self.rows()
        self.assertFalse(
            self.call(
                runner,
                "slacker",
                "report",
                task_id=1,
                attempt_id=task["attempt_id"],
                revision=task["revision"],
                kind="complete",
                evidence=forged,
            )["ok"]
        )
        self.assertEqual(self.rows(), before)
        self.assertNotIn(forged, self.kept(runner))

    def test_the_text_is_kept_nowhere(self):
        runner = self.start()
        self.both(runner)
        self.finish(runner)
        self.assert_no_words(runner)
        for name in ("lead", "slacker"):
            for turn in self.turns(name):
                self.assertNotIn(ASKED, turn)


class IncidentTest(RunFixture):
    def incidents(self):
        with open(os.path.join(self.state, "incidents.json"), encoding="utf-8") as f:
            return json.load(f)

    def stuck(self, mode):
        runner = self.start()
        children = self.role("lead"), self.role("slacker", mode=mode)
        self.ready(runner, "lead", "slacker")
        self.request()
        return runner, children

    def test_a_held_prompt_is_raised_and_the_lead_picks_it_up(self):
        runner, _ = self.stuck("stuck")

        def picked():
            if not os.path.exists(os.path.join(self.state, "incidents.json")):
                return False
            return any(
                runner.host.router.incident_picked_up(item["id"]) == "lead"
                for item in self.incidents().values()
            )

        self.drive(runner, picked, "never picked up")
        self.assertEqual(self.settle(runner)["incidents"], ["slacker"])
        self.assertEqual(len(self.incidents()), 1)
        replies = [m for m in self.log("slacker", "received") if "method" not in m]
        self.assertNotIn("approval-1", [m["id"] for m in replies])

    def test_a_restart_keeps_one_incident_for_the_orphaned_attempt(self):
        runner, children = self.stuck("no-ack")
        self.drive(
            runner,
            lambda: runner.host.router.list_tasks()
            and runner.host.router.show(1)["state"] == "delivered",
            "never delivered",
        )
        self.assertEqual(self.settle(runner)["incidents"], [])
        runner.close()
        for child in children:
            child.wait(10)
        again = self.start()
        self.assertEqual(self.settle(again)["incidents"], [])  # not yet released
        self.assertFalse(os.path.exists(os.path.join(self.state, "incidents.json")))
        replacements = self.both(again)
        self.assertEqual(self.settle(again)["incidents"], ["slacker"])
        first = self.incidents()
        again.close()
        for child in replacements:
            child.wait(10)
        third = self.start()
        self.both(third)
        self.settle(third)
        self.assertEqual(self.incidents(), first)
        (item,) = first.values()
        self.assertFalse(third.host.router.may_pick_up(item["id"]))


class IdentityTest(RunFixture):
    """A restart never re-enrolls an identity that exists."""

    def delivered(self):
        """An assignment that reached the worker, which has not answered it."""
        runner = self.start()
        children = self.role("lead"), self.role("slacker", mode="no-ack")
        self.ready(runner, "lead", "slacker")
        self.request()
        self.drive(
            runner,
            lambda: runner.host.router.list_tasks()
            and runner.host.router.show(1)["state"] == "delivered",
            "never delivered",
        )
        runner.close()
        for child in children:
            child.wait(10)

    def workers(self):
        with open(os.path.join(self.state, "workers.json"), encoding="utf-8") as f:
            return json.load(f)

    def save_workers(self, value):
        path = os.path.join(self.state, "workers.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(value, handle)

    def refused_unchanged(self):
        before, saved = self.rows(), self.workers()
        self.refused("identity-credential-mismatch", self.start)
        self.assertEqual(self.rows(), before)
        self.assertEqual(self.workers(), saved)

    def test_missing_or_mismatched_is_refused_and_the_exact_one_restores(self):
        self.delivered()
        good, before = self.workers(), self.rows()
        # Consecutive refusals on one database: none may keep it locked.
        for bad in ({}, {"slacker": "another-credential"}, {"slacker": ""}):
            with self.subTest(bad=bad):
                self.save_workers(bad)
                self.refused_unchanged()
        os.unlink(os.path.join(self.state, "workers.json"))
        self.refused("identity-credential-mismatch", self.start)
        self.assertEqual(self.rows(), before)
        self.assertFalse(os.path.exists(os.path.join(self.state, "workers.json")))
        os.close(os.open(os.path.join(self.state, "workers.json"), os.O_CREAT, 0o600))
        self.save_workers(good)
        runner = self.start()  # a cold restart, with the exact credential
        after = self.rows()
        for table in ("agents", "credentials", "tasks", "attempts"):
            self.assertEqual(after[table], before[table], table)
        router = runner.host.router
        task = router.show(1)
        self.assertEqual(
            router.report(
                good["slacker"],
                1,
                task["attempt_id"],
                "ack",
                "picked up",
                "original",
                expected_revision=task["revision"],
            ),
            "applied",
        )

    def test_a_changed_lead_token_is_refused_before_any_write(self):
        self.delivered()
        other = "another-lead-token"
        self.write("ops.token", other, 0o600)
        digest = hashlib.sha256(other.encode()).hexdigest()
        self.write(
            "bindings.json",
            json.dumps({"roles": {"ops": {"lead": "lead", "token_sha256": digest}}}),
            0o644,
        )
        self.refused_unchanged()

    def test_a_crash_before_enrollment_finishes_with_the_saved_credential(self):
        os.close(os.open(os.path.join(self.state, "workers.json"), os.O_CREAT, 0o600))
        self.save_workers({"slacker": "saved-before-the-crash"})
        self.start()
        self.assertEqual(self.workers(), {"slacker": "saved-before-the-crash"})
        generations = {row[0]: row[2] for row in self.rows()["agents"]}
        self.assertEqual(generations, {"lead": 1, "slacker": 1})


class RunManifestTest(RunFixture):
    def test_valid(self):
        self.assertEqual(self.config().codex_version, "0.180.0")

    def test_refusals(self):
        role = self.run_data["roles"]["lead"]
        cases = (
            ("roles", {"lead": role}, "unserved-role"),
            ("roles", {"lead": role, "slacker": {**role, "sandbox": "read-only"}}, "bad-role"),
            ("roles", {"lead": {**role, "sandbox": "danger-full-access"}, "slacker": role}, "bad-role"),
            ("bridge_uid", UID, "shared-uid"),
            ("policy", {"other": ["change"]}, "bad-policy"),
            ("codex_version", "latest", "bad-manifest"),
            ("review", {}, "bad-review"),
            ("review", {**self.run_data["review"], "ttl": 86400}, "bad-review"),
            ("review", {**self.run_data["review"], "uid": UID}, "shared-uid"),
            ("review", {**self.run_data["review"], "uid": UID + 2}, "shared-uid"),
            ("review", {**self.run_data["review"], "uid": os.getuid()}, "shared-uid"),
        )
        good = dict(self.run_data)
        for key, value, reason in cases:
            with self.subTest(key=key, reason=reason):
                self.run_data = {**good, key: value}
                self.refused(reason, self.config)

    def test_the_socket_directory_and_key_must_be_exact(self):
        config, manifest = self.config(), self.manifest()
        os.chmod(os.path.dirname(self.socket), 0o2770)
        self.refused("unsafe-socket", lambda: run.check_run(manifest, config, self.system))
        os.chmod(os.path.dirname(self.socket), 0o2750)
        os.chmod(os.path.dirname(self.reviews), 0o2770)
        self.refused("unsafe-review", lambda: run.check_run(manifest, config, self.system))
        os.chmod(os.path.dirname(self.reviews), 0o2750)
        self.write("handoff.key", "short", 0o600)
        self.refused("unsafe-token", lambda: run.check_run(manifest, config, self.system))


class ReadyTest(RunFixture):
    def check(self, runner=None):
        """The one-shot check on its own thread, while `runner` serves here."""
        manifest, path = self.manifest(), self.run_path()
        result = {}

        def ask():
            try:
                result["roles"] = run.check_ready(
                    manifest, path, self.system, procs=Procs(self.system.served)
                )
            except Denied as denial:
                result["reason"] = denial.reason

        thread = threading.Thread(target=ask)
        thread.start()
        end = time.monotonic() + 30
        while thread.is_alive() and time.monotonic() < end:
            if runner is None:
                thread.join(0.05)
            else:
                runner.serve(0.05)
        thread.join(1)
        self.assertFalse(thread.is_alive())
        return result.get("roles") or result["reason"]

    def ready_socket(self):
        return os.path.join(os.path.dirname(self.socket), "ready.sock")

    def readiness(self, runner):
        return runner.host.broker._RoutingBroker__ready

    def test_cold_startup(self):
        self.assertEqual(self.check(), "broker-unavailable")
        runner = self.start()
        self.assertEqual(os.stat(self.ready_socket()).st_mode & 0o777, 0o600)
        self.system.ready_timeout = 2
        self.assertEqual(self.check(runner), "initializing-timeout")
        self.role("lead")
        self.ready(runner, "lead")
        self.assertEqual(self.check(runner), "initializing-timeout")  # one of two
        self.role("slacker")
        self.ready(runner, "lead", "slacker")
        self.assertEqual(self.check(runner), ["lead", "slacker"])
        runner.close()
        self.assertFalse(os.path.exists(self.ready_socket()))

    def test_one_check_waits_for_a_delayed_start(self):
        runner = self.start()
        manifest, path = self.manifest(), self.run_path()
        asked, result = [], {}
        answer = runner._answer_ready

        def counted():
            asked.append(1)
            answer()

        runner._answer_ready = counted

        def ask():
            try:
                result["roles"] = run.check_ready(
                    manifest, path, self.system, procs=Procs(self.system.served)
                )
            except Denied as denial:
                result["reason"] = denial.reason

        thread = threading.Thread(target=ask)
        thread.start()
        waiting = ["lead", "slacker"]
        end = time.monotonic() + 30
        while thread.is_alive() and time.monotonic() < end:
            runner.tick()
            runner.serve(0.05)
            # Each role starts only after the check has already been told to wait.
            if waiting and len(asked) > 2 - len(waiting):
                self.role(waiting.pop(0))
        thread.join(1)
        self.assertEqual(result, {"roles": ["lead", "slacker"]})
        self.assertGreater(len(asked), 1)

    def test_a_role_lost_during_startup_is_not_waited_for(self):
        runner = self.start()
        lead = self.role("lead")
        self.ready(runner, "lead")
        lead.kill()
        lead.wait()
        self.assertEqual(self.check(runner), "not-ready")

    def test_checking_changes_nothing(self):
        runner = self.start()
        self.both(runner)
        self.settle(runner)
        runner.launcher.spawn = lambda *a, **k: self.fail("the broker spawned")
        before = self.rows(), self.turns("lead"), self.turns("slacker")
        files = sorted(os.listdir(self.state))
        for _ in range(2):
            self.assertEqual(self.check(runner), ["lead", "slacker"])
        self.assertEqual(
            (self.rows(), self.turns("lead"), self.turns("slacker")), before
        )
        self.assertEqual(sorted(os.listdir(self.state)), files)
        self.assertEqual(os.listdir(self.system.evidence_dir), [])
        self.assertEqual(len(self.children), 2)

    def test_expired_readiness(self):
        runner = self.start()
        self.both(runner)
        self.settle(runner)
        self.readiness(runner)["slacker"]["expires"] = 0
        self.assertEqual(self.check(runner), "not-ready")
        self.assertNotIn("slacker", self.readiness(runner))

    def test_rebound_readiness(self):
        runner = self.start()
        self.both(runner)
        self.settle(runner)
        identity = runner.host.identity
        process = identity.current("lead")
        identity.unbind("lead")
        identity.bind("lead", UID, process, 60)  # the same process, bound anew
        self.assertEqual(self.check(runner), "not-ready")

    def test_a_stale_thread_binding(self):
        runner = self.start()
        self.both(runner)
        thread, process = runner.waker.sessions["lead"]
        runner.waker.sessions["lead"] = (thread, {**process, "start": 1})
        self.assertEqual(self.check(runner), "not-ready")

    def test_a_replaced_role(self):
        runner = self.start()
        lead, _ = self.both(runner)
        name = "agent-role@lead.service"
        self.system.units[name] = ("active", lead.pid + 1, INVOKED)
        self.assertEqual(self.check(runner), "stale-role")
        self.system.units[name] = ("inactive", 0, "")
        self.assertEqual(self.check(runner), "service-not-active")
        del self.system.units[name]
        lead.kill()
        lead.wait()
        self.assertEqual(self.check(runner), "not-ready")

    def test_another_broker_process_or_invocation(self):
        runner = self.start()
        self.both(runner)
        for unit, reason in (
            (("active", os.getpid() + 1, INVOKED), "not-the-broker-service"),
            (("active", os.getpid(), "b" * 32), "stale-invocation"),
            (("activating", os.getpid(), INVOKED), "service-not-active"),
        ):
            with self.subTest(reason=reason):
                self.system.units[run.BROKER_SERVICE] = unit
                self.assertEqual(self.check(runner), reason)

    def test_a_broker_restarted_during_the_check(self):
        runner = self.start()
        self.both(runner)
        answers = [INVOKED, "b" * 32]
        real = self.system.service

        def service(name, timeout):
            if name == run.BROKER_SERVICE:
                return "active", os.getpid(), answers.pop(0)
            return real(name, timeout)

        self.system.service = service
        self.assertEqual(self.check(runner), "broker-replaced")

    def test_a_silent_broker_times_out(self):
        self.start()  # listening, and never served
        self.system.ready_timeout = 0.2
        self.assertEqual(self.check(), "timeout")

    def test_replayed_duplicate_and_unknown_replies(self):
        self.system.ready_timeout = 5
        listener = listen(self.ready_socket(), 0o600)
        self.addCleanup(listener.close)
        listener.settimeout(10)

        def answered(reply):
            def serve():
                connection, _ = listener.accept()
                with connection:
                    asked = json.loads(connection.recv(4096))
                    connection.sendall(reply(asked["nonce"]))

            thread = threading.Thread(target=serve)
            thread.start()
            try:
                return self.check()
            finally:
                thread.join(15)

        def line(value):
            return (json.dumps(value) + "\n").encode()

        def good(nonce, roles):
            return {"ok": True, "nonce": nonce, "invocation": INVOKED, "roles": roles}

        boot = Processes().boot_id()
        entry = {"boot": boot, "pid": os.getpid(), "start": 1, "thread": "t"}
        cases = (
            (lambda n: line(good("0" * 64, {})), "stale-reply"),
            (lambda n: line(good(n, {"lead": entry})), "role-inventory"),
            (
                lambda n: line(good(n, {"lead": entry, "slacker": entry})),
                "duplicate-role",
            ),
            (
                lambda n: line(good(n, {})).replace(b'"ok"', b'"ok": false, "ok"'),
                "bad-ready-message",
            ),
            (lambda n: line(good(n, {})) * 2, "bad-ready-message"),
            (lambda n: b"", "broker-unavailable"),
            # The listener answers once, so any retry here would be a timeout.
            (lambda n: line({"ok": False, "nonce": n}), "not-ready"),
            (
                lambda n: line({"ok": False, "nonce": n, "state": "initializing"}),
                "bad-ready-message",
            ),
            (
                lambda n: line(
                    {
                        "ok": False,
                        "nonce": n,
                        "invocation": "b" * 32,
                        "state": "initializing",
                    }
                ),
                "stale-invocation",
            ),
        )
        for reply, reason in cases:
            with self.subTest(reason=reason):
                self.assertEqual(answered(reply), reason)


class NotifyTest(unittest.TestCase):
    def test_ready_is_sent_to_the_notify_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "notify")
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
                server.bind(path)
                server.settimeout(5)
                with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": path}):
                    run.notify_ready()
                self.assertEqual(server.recv(64), b"READY=1")

    def test_an_unusable_notify_socket_is_not_ignored(self):
        with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": "relative"}):
            self.assertRaises(Denied, run.notify_ready)
        with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": "/nonexistent/notify"}):
            self.assertRaises(OSError, run.notify_ready)


class Bridge:
    def __init__(self):
        self.calls = []

    def returns(self):
        return [(1, "r")]

    def send(self, message):
        self.calls.append(message)
        raise LookupError("private detail")

    def bound(self, route):
        raise KeyError


class Closed(Exception):
    pass


class BridgeLinkTest(Fixture):
    def serve(self, bridge, broker_uid=os.getuid()):
        path = os.path.join(self.root, "bridge.sock")
        listener = listen(path)
        listener.settimeout(10)
        thread = threading.Thread(
            target=serve_once, args=(listener, bridge, broker_uid, Closed)
        )
        thread.start()

        def stop():
            thread.join(15)
            listener.close()
            if os.path.exists(path):
                os.unlink(path)

        return BridgeLink(path, os.getuid()), stop

    def test_answers_and_failures(self):
        bridge = Bridge()
        for call, expected in (
            (lambda link: link.returns(), [(1, "r")]),
            (lambda link: link.send({"a": 1}), BridgeUnavailable),
        ):
            link, stop = self.serve(bridge)
            if isinstance(expected, type):
                self.assertRaises(expected, call, link)
            else:
                self.assertEqual(call(link), expected)
            stop()
        self.assertEqual(bridge.calls, [{"a": 1}])

    def test_another_uid_is_not_served(self):
        bridge = Bridge()
        link, stop = self.serve(bridge, broker_uid=os.getuid() + 1)
        self.assertRaises(BridgeUnavailable, link.send, {})
        stop()
        self.assertEqual(bridge.calls, [])

    def test_nothing_sent_is_not_queued(self):
        link = BridgeLink(os.path.join(self.root, "absent"), os.getuid())
        self.assertRaises(NotQueued, link.send, {})
        self.assertRaises(BridgeUnavailable, link.pending)


class RoleTest(unittest.TestCase):
    def test_the_copied_file_needs_only_the_standard_library(self):
        tree = ast.parse(Path(ROLE).read_bytes())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                names.add(node.module)
        self.assertEqual(names, {"os", "socket", "sys", "time"})

    def test_paths_must_be_absolute(self):
        self.assertEqual(role_module.main(["roles.sock", "/bin/true"]), 2)
        self.assertEqual(role_module.main(["/roles.sock", "codex"]), 2)


if __name__ == "__main__":
    unittest.main()
