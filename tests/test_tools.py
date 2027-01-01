"""The launcher's tool channel against the scripted app-server. Uids are simulated."""

import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest

from agent_lifecycle.launcher import Launcher
from agent_lifecycle.process import Info, Processes
from agent_lifecycle.service import ProcessBindings
from agent_lifecycle.supervision import Denied

SERVER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripted_app_server.py")
UID = os.getuid() + 1000
PICKUP = {"tool": "pickup", "arguments": {"incident_id": "inc-1", "attempt_id": 7}}


def approval(number):
    return {
        "_send": {
            "id": number,
            "method": "item/commandExecution/requestApproval",
            "params": {"threadId": "$thread"},
        }
    }


def resolved(number, thread="$thread"):
    return {
        "method": "serverRequest/resolved",
        "params": {"threadId": thread, "requestId": number},
    }


class Procs(Processes):
    """Real processes, each reported under the uid it was asked to have."""

    def __init__(self):
        self.uids = {}

    def inspect(self, pid):
        info = super().inspect(pid)
        if info is None or pid not in self.uids:
            return info
        return Info(start=info.start, uid=self.uids[pid], argv=info.argv)

    def credential_uid(self, pid, uid):
        return os.getuid()  # what the kernel really says here


class Service:
    def __init__(self):
        self.calls = []
        self.fail = None

    def handle(self, peer, request):
        self.calls.append((peer.pid, peer.uid, request["op"]))
        if self.fail:
            raise self.fail
        return {"ok": True, "result": None}


class ToolTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name
        self.procs = Procs()
        self.children = []
        self.addCleanup(self.reap)
        self.service = Service()
        self.start()

    def reap(self):
        for child in self.children:
            child.kill()
            child.wait()

    def spawn(self, argv, *, user, group, extra_groups, **options):
        child = subprocess.Popen(argv, **options)
        self.procs.uids[child.pid] = user
        self.children.append(child)
        return child

    def start(self, tools=True):
        self.launcher = Launcher(
            self.procs, "0.180.0", spawn=self.spawn, timeout=10, tools=tools
        )
        self.identity = ProcessBindings(self.procs, time.time)
        self.launcher.attach(
            types.SimpleNamespace(
                identity=self.identity,
                waker=None,
                databases=types.SimpleNamespace(
                    path=lambda name: os.path.join(self.directory, name)
                ),
            )
        )
        if tools:
            self.launcher.expose(self.service)
        self.addCleanup(self.launcher.close)

    def launch(self, calls, mode="tools"):
        self.log = os.path.join(self.directory, f"{len(self.children)}.log")
        argv = [sys.executable, SERVER, mode, self.log, json.dumps(calls)]
        self.launcher.launch(
            "lead", UID, UID, argv, self.directory, 60, dict(os.environ)
        )

    def received(self):
        with open(self.log, encoding="utf-8") as log:
            return [json.loads(line)["received"] for line in log]

    def answers(self, count):
        deadline = time.monotonic() + 5
        while True:
            self.launcher.poll()
            replies = [
                json.loads(m["result"]["contentItems"][0]["text"])
                for m in self.received()
                if "method" not in m
            ]
            if len(replies) >= count or time.monotonic() > deadline:
                return [r.get("reason", "ok") for r in replies]
            time.sleep(0.01)

    def run_calls(self, calls):
        self.launch(calls)
        self.assertEqual(self.launcher.announce("lead"), "sent")
        return self.answers(len(calls))

    def test_one_pickup_and_the_negative_controls(self):
        replies = self.run_calls(
            [
                {},
                PICKUP,
                dict(PICKUP, callId="again"),
                {"callId": "call-0"},
                {"threadId": "thread-other"},
                {"turnId": "turn-9"},
                dict(PICKUP, arguments={"incident_id": "inc-2", "attempt_id": True}),
            ]
        )
        self.assertEqual(
            replies,
            [
                "ok",
                "ok",
                "already-picked-up",
                "replayed-call",
                "foreign-thread",
                "stale-turn",
                "bad-request",
            ],
        )
        pid = self.children[0].pid
        self.assertEqual(self.service.calls, [(pid, UID, "ready"), (pid, UID, "pickup")])
        self.assertEqual(self.launcher.announce("lead"), "duplicate")

    def test_an_uncertain_pickup_is_not_run_by_the_next_process(self):
        self.service.fail = KeyboardInterrupt()  # the host dies mid-call
        self.launch([PICKUP])
        self.launcher.announce("lead")
        with self.assertRaises(KeyboardInterrupt):
            self.answers(1)
        self.launcher.close()
        self.children[0].wait(5)  # its input ended
        self.service.fail = None
        self.start()
        self.assertEqual(self.run_calls([PICKUP]), ["uncertain-earlier-call"])
        self.assertEqual(len(self.service.calls), 1)

    def test_a_rebind_while_a_call_waits_refuses_it(self):
        self.launch([{}])
        self.launcher.announce("lead")
        channel = self.launcher.channels["lead"]
        deadline = time.monotonic() + 5
        while not channel.calls and time.monotonic() < deadline:
            channel.drain()
            time.sleep(0.01)
        self.identity.bind("lead", UID, channel.process, 60)
        self.assertEqual(self.answers(1), ["registration-changed"])
        self.assertEqual(self.service.calls, [])

    def turn_starts(self):
        return sum(m.get("method") == "turn/start" for m in self.received())

    def expire(self):
        self.identity.clock = lambda: time.time() + 120  # the lease is 60

    def test_an_expired_lease_is_not_announced(self):
        self.launch([{}])
        self.expire()
        self.assertEqual(self.launcher.announce("lead"), "unsupported")
        self.assertEqual(self.turn_starts(), 0)

    def test_a_lease_that_expires_during_the_claim_sends_nothing(self):
        self.launch([{}])
        record = self.launcher.ledger.announce

        def slow(role, process, binding, status):
            record(role, process, binding, status)
            if status == "executing":
                self.expire()

        self.launcher.ledger.announce = slow
        self.assertEqual(self.launcher.announce("lead"), "unsupported")
        self.assertEqual(self.turn_starts(), 0)
        channel = self.launcher.channels["lead"]
        self.assertIsNone(
            self.launcher.ledger.announced("lead", channel.process, 1)
        )

    def test_a_rebind_before_the_first_drain_refuses_the_turns_calls(self):
        self.launch([{}, PICKUP])
        self.assertEqual(self.launcher.announce("lead"), "sent")
        channel = self.launcher.channels["lead"]
        self.assertEqual(channel.calls, [])  # nothing read yet
        self.identity.bind("lead", UID, channel.process, 60)
        self.assertEqual(self.answers(2), ["registration-changed"] * 2)
        self.assertEqual(self.service.calls, [])

    def drain_until(self, condition):
        channel = self.launcher.channels["lead"]
        deadline = time.monotonic() + 5
        while not condition(channel) and time.monotonic() < deadline:
            channel.drain()
            time.sleep(0.01)
        self.assertTrue(condition(channel))

    def replies(self):
        return [m for m in self.received() if "method" not in m]

    def test_a_draft_refuses_a_queued_call(self):
        self.launch([PICKUP])
        self.launcher.announce("lead")
        self.launcher.set_draft("lead", "mine")
        self.assertEqual(self.answers(1), ["held"])
        self.assertEqual(self.service.calls, [])
        self.assertEqual(self.launcher.draft("lead"), "mine")

    def test_a_held_approval_refuses_calls_and_stays_unanswered(self):
        self.launch([approval("a-1"), PICKUP])
        self.launcher.announce("lead")
        self.assertEqual(self.answers(1), ["held"])
        self.assertEqual(self.service.calls, [])
        self.assertEqual([m["id"] for m in self.replies()], ["tool-1"])
        self.assertIn("a-1", self.launcher.held_prompts("lead"))

    def test_half_a_prompt_holds_a_queued_call(self):
        self.launch([PICKUP, {"_raw": '{"id": "a-1", "method": "item/comm'}])
        self.launcher.announce("lead")
        self.drain_until(lambda c: c.calls and c._buffer)
        for _ in range(3):
            self.launcher.poll()
        self.assertEqual((self.service.calls, self.replies()), ([], []))

    def test_an_approval_reusing_a_call_id_gets_no_reply(self):
        for calls in ([PICKUP, approval("tool-0")], [approval("tool-1"), PICKUP]):
            with self.subTest(calls=calls):
                self.launch(calls)
                self.assertEqual(self.launcher.announce("lead"), "sent")
                self.drain_until(lambda c: c.broken)
                self.launcher.poll()
                self.assertEqual((self.service.calls, self.replies()), ([], []))
                self.reap()  # the role is free for the next case

    def test_an_unsolicited_turn_authorizes_nothing(self):
        started = {
            "method": "turn/started",
            "params": {"threadId": "$thread", "turn": {"id": "turn-99"}},
        }
        self.launch([{"_send": started}, dict(PICKUP, turnId="turn-99")])
        self.launcher.announce("lead")
        self.assertEqual(self.answers(1), ["stale-turn"])
        self.assertEqual(self.service.calls, [])

    def test_another_thread_cannot_resolve_a_held_approval(self):
        other = {"_send": resolved("a-1", "thread-other")}
        self.launch([approval("a-1"), other, PICKUP])
        self.launcher.announce("lead")
        self.assertEqual(self.answers(1), ["held"])
        self.assertIn("a-1", self.launcher.held_prompts("lead"))
        self.assertEqual(self.service.calls, [])

    def test_its_own_thread_resolves_an_approval(self):
        self.launch([approval("a-1"), {"_send": resolved("a-1")}, PICKUP])
        self.launcher.announce("lead")
        self.assertEqual(self.answers(1), ["ok"])
        self.assertEqual(self.launcher.held_prompts("lead"), {})

    def withdraw(self):
        """Have the server resolve the call now, and wait until it can be read."""
        self.children[0].send_signal(signal.SIGUSR2)
        sock = self.launcher.channels["lead"].sock
        self.assertTrue(select.select([sock], [], [], 5)[0])

    def poll_queued(self):
        self.launcher.announce("lead")
        self.drain_until(lambda c: c.calls)
        self.launcher.poll()
        time.sleep(0.2)  # a wrong reply would have been logged by now
        self.assertEqual(self.replies(), [])
        self.assertEqual(self.launcher.channels["lead"].calls, [])
        return self.launcher.ledger.db.execute("SELECT status FROM calls").fetchall()

    def test_a_call_resolved_during_the_claim_does_not_run(self):
        self.launch([PICKUP, {"_later": resolved("tool-0")}])
        claim = self.launcher.ledger.claim

        def slow(*args):
            why = claim(*args)
            self.withdraw()
            return why

        self.launcher.ledger.claim = slow
        self.assertEqual(self.poll_queued(), [("refused",)])
        self.assertEqual(self.service.calls, [])

    def test_a_call_resolved_while_it_runs_gets_no_reply(self):
        self.launch([PICKUP, {"_later": resolved("tool-0")}])
        handle = self.service.handle

        def slow(peer, request):
            answer = handle(peer, request)
            self.withdraw()
            return answer

        self.service.handle = slow
        self.assertEqual(self.poll_queued(), [("done",)])
        self.assertEqual(len(self.service.calls), 1)

    def test_another_process_on_the_socket_ends_the_channel(self):
        self.launch([PICKUP], mode="stranger")
        self.launcher.announce("lead")
        channel = self.launcher.channels["lead"]
        deadline = time.monotonic() + 5
        while not channel.broken and time.monotonic() < deadline:
            self.launcher.poll()
            time.sleep(0.01)
        self.assertTrue(channel.broken)
        self.assertEqual(self.service.calls, [])
        self.assertEqual(channel.state()["exclusive"], False)

    def test_a_draft_holds_the_ready_turn(self):
        self.launch([{}])
        self.launcher.set_draft("lead", "mine")
        self.assertEqual(self.launcher.announce("lead"), "deferred")
        self.assertEqual(self.launcher.draft("lead"), "mine")
        self.assertFalse([m for m in self.received() if m.get("method") == "turn/start"])

    def test_disabled_by_default(self):
        self.start(tools=False)
        with self.assertRaises(Denied):
            self.launcher.expose(self.service)
        self.launch([], mode="done")
        self.assertEqual(self.launcher.announce("lead"), "unsupported")
        hello, _, start = self.received()[:3]
        self.assertNotIn("capabilities", hello["params"])
        self.assertNotIn("dynamicTools", start["params"])


if __name__ == "__main__":
    unittest.main()
