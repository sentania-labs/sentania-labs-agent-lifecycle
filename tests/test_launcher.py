"""The launcher against a scripted app-server. Uids are simulated here."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest

from agent_lifecycle.launcher import Launcher
from agent_lifecycle.process import Info, Processes
from agent_lifecycle.service import ProcessBindings
from agent_lifecycle.supervision import Denied
from agent_lifecycle.wake import CodexAppServerWake

SERVER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripted_app_server.py")
UID = os.getuid() + 1000


class Procs(Processes):
    """Real processes, each reported under the uid it was asked to have."""

    def __init__(self):
        self.uids = {}

    def inspect(self, pid):
        info = super().inspect(pid)
        if info is None or pid not in self.uids:
            return info
        return Info(start=info.start, uid=self.uids[pid], argv=info.argv)


class LauncherTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name
        self.procs = Procs()
        self.children = []
        self.addCleanup(self.reap)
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

    def start(self):
        """A host's parts, as on every start."""
        self.launcher = Launcher(self.procs, "0.180.0", spawn=self.spawn, timeout=10)
        self.waker = CodexAppServerWake(
            self.launcher,
            os.path.join(self.directory, "wakes.db"),
            "0.180.0",
            enabled=True,
            eligible=lambda key, recipient: True,
        )
        self.addCleanup(self.waker.close)
        self.identity = ProcessBindings(self.procs, time.time)
        host = types.SimpleNamespace(
            identity=self.identity,
            waker=self.waker,
            databases=types.SimpleNamespace(
                path=lambda name: os.path.join(self.directory, name)
            ),
        )
        self.launcher.attach(host)
        self.addCleanup(self.launcher.close)

    def launch(self, role="lead", mode="done", uid=UID):
        log = os.path.join(self.directory, f"{role}.log")
        return self.launcher.launch(
            role,
            uid,
            uid,
            [sys.executable, SERVER, mode, log],
            self.directory,
            60,
            dict(os.environ),
        )

    def wake(self, key="k", role="lead"):
        return self.waker.wake(key, role, self.identity.current(role))

    def received(self, role="lead"):
        with open(os.path.join(self.directory, f"{role}.log"), encoding="utf-8") as log:
            return [json.loads(line)["received"] for line in log]

    def turns(self, role="lead"):
        return sum(m.get("method") == "turn/start" for m in self.received(role))

    def test_one_live_process_per_role_and_per_uid(self):
        self.launch()
        self.assertEqual(
            self.identity.current("lead")["pid"], self.children[0].pid
        )
        for role, uid, reason in (
            ("lead", UID, "role-occupied"),
            ("lead", UID + 1, "role-occupied"),
            ("worker", UID, "shared-uid"),
            ("worker", os.getuid(), "shared-uid"),
            ("worker", 0, "shared-uid"),
        ):
            with self.assertRaises(Denied) as caught:
                self.launch(role, uid=uid)
            self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(len(self.children), 1)

    def test_a_restarted_host_does_not_start_a_second_session(self):
        self.launch()
        forgotten = self.launcher.channels.pop("lead")
        # Closed only after the check: closing would end the process's input.
        self.addCleanup(forgotten.close)
        self.start()  # the new host knows nothing, and the process did not exit
        with self.assertRaises(Denied) as caught:
            self.launch()
        self.assertEqual(caught.exception.reason, "role-occupied")
        self.assertTrue(forgotten.alive())
        forgotten.close()

    def test_wake_is_one_turn(self):
        self.launch()
        self.assertEqual(self.wake(), "sent")
        self.assertEqual(self.wake(), "duplicate")
        self.assertEqual(self.turns(), 1)

    def test_draft_is_kept_and_holds_the_wake(self):
        self.launch()
        self.launcher.set_draft("lead", "half a thought")
        self.assertEqual(self.wake(), "deferred")
        self.assertEqual(self.turns(), 0)
        self.assertEqual(self.launcher.draft("lead"), "half a thought")
        self.launcher.set_draft("lead", "")
        self.assertEqual(self.waker.recheck(), {"k": "sent"})
        self.assertEqual(self.turns(), 1)

    def test_held_prompt_is_never_answered_or_steered_past(self):
        self.launch(mode="prompt")
        self.assertEqual(self.wake("first"), "sent")
        deadline = time.monotonic() + 5
        while not self.launcher.held_prompts("lead") and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(
            self.launcher.held_prompts("lead"),
            {"approval-1": "item/commandExecution/requestApproval"},
        )
        self.assertEqual(self.wake("second"), "deferred")
        self.assertEqual(self.waker.recheck(), {"second": "deferred"})
        self.assertEqual(self.turns(), 1)
        sent = self.received()
        self.assertFalse([m for m in sent if "method" not in m])  # no replies
        self.assertFalse([m for m in sent if m.get("method") == "turn/steer"])

    def refused(self, reason, *args, **kwargs):
        with self.assertRaises(Denied) as caught:
            self.launch(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)

    def test_concurrent_roles_cannot_take_one_uid(self):
        spawn = self.launcher.spawn

        def slow(argv, **options):
            time.sleep(0.3)  # the other role arrives while this one is spawning
            return spawn(argv, **options)

        self.launcher.spawn = slow
        outcomes = []

        def run(role):
            try:
                self.launch(role)
                outcomes.append("launched")
            except Denied as denial:
                outcomes.append(denial.reason)

        threads = [
            threading.Thread(target=run, args=(role,)) for role in ("lead", "worker")
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(15)
        self.assertEqual(sorted(outcomes), ["launched", "shared-uid"])
        self.assertEqual(len(self.children), 1)

    def test_a_host_lost_during_the_spawn_stays_ambiguous(self):
        class Died(BaseException):
            pass

        intents = []

        def lost(argv, **options):
            with open(os.path.join(self.directory, "launches.json")) as handle:
                intents.append(json.load(handle)["lead"])
            self.spawn(argv, **options)  # the process starts, then the host dies
            raise Died

        self.launcher.spawn = lost
        with self.assertRaises(Died):
            self.launch()
        self.assertEqual((intents[0]["pending"], intents[0]["uid"]), (True, UID))
        self.start()
        self.refused("launch-ambiguous")
        self.refused("launch-ambiguous", "worker")  # the uid is still reserved
        with self.assertRaises(Denied):
            self.launcher.release("lead")  # needs the attestation
        self.reap()
        self.launcher.release("lead", confirm_terminated=True)
        self.launch()

    def test_a_spawn_that_raised_reserves_nothing(self):
        def missing(argv, **options):
            raise FileNotFoundError

        self.launcher.spawn = missing
        with self.assertRaises(FileNotFoundError):
            self.launch()
        self.launcher.spawn = self.spawn
        self.launch("worker")

    def test_half_a_prompt_is_not_idle(self):
        self.launch(mode="partial")
        self.assertEqual(self.wake("first"), "sent")
        channel = self.launcher.channels["lead"]
        deadline = time.monotonic() + 5
        while len(channel._buffer) != 58 and time.monotonic() < deadline:
            channel.drain()
            time.sleep(0.01)
        self.assertEqual(len(channel._buffer), 58)
        self.assertIsNone(channel.state()["pendingPrompt"])
        self.assertEqual(self.wake("second"), "deferred")
        self.children[0].send_signal(signal.SIGUSR2)
        while not self.launcher.held_prompts("lead") and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(self.launcher.held_prompts("lead"))
        self.assertEqual(self.waker.recheck(), {"second": "deferred"})
        self.assertEqual(self.turns(), 1)

    def blocked_during_send(self, mutate, retry):
        """`mutate` from another thread, just after the claim, must wait."""
        self.launch()
        if retry:
            self.launcher.set_draft("lead", "x")
            self.assertEqual(self.wake(), "deferred")
            self.launcher.set_draft("lead", "")
        claim = self.waker._claim
        other = threading.Thread(target=mutate)
        waited = []

        def claimed(*args):
            won = claim(*args)
            other.start()
            other.join(0.3)
            waited.append(other.is_alive())
            return won

        self.waker._claim = claimed
        if retry:
            self.assertEqual(self.waker.recheck(), {"k": "sent"})
        else:
            self.assertEqual(self.wake(), "sent")
        other.join(5)
        self.assertEqual(waited, [True])
        self.assertFalse(other.is_alive())
        self.assertEqual(self.turns(), 1)

    def test_draft_waits_for_the_first_send(self):
        self.blocked_during_send(lambda: self.launcher.set_draft("lead", "y"), False)

    def test_draft_waits_for_a_retry(self):
        self.blocked_during_send(lambda: self.launcher.set_draft("lead", "y"), True)

    def test_unbind_waits_for_the_first_send(self):
        self.blocked_during_send(lambda: self.identity.unbind("lead"), False)

    def test_unbind_waits_for_a_retry(self):
        self.blocked_during_send(lambda: self.identity.unbind("lead"), True)

    def test_a_crash_during_the_send_is_never_replayed(self):
        self.launch(mode="die")
        self.assertEqual(self.wake(), "uncertain")
        self.children[0].wait(5)
        self.launch()  # proven gone: a new process may take the role
        self.assertEqual(self.wake(), "stale")
        self.assertEqual(self.launcher.recheck(), {})
        self.assertEqual(self.turns(), 1)  # the old process's, in the shared log

    def test_an_unsent_notification_moves_to_the_new_session(self):
        self.launch()
        self.launcher.set_draft("lead", "x")
        self.assertEqual(self.wake("escalation:1:lead:1:0"), "deferred")
        self.assertEqual(self.wake("assign:1"), "deferred")
        self.children[0].kill()
        self.children[0].wait(5)
        self.launch()
        self.assertEqual(self.launcher.draft("lead"), "x")  # preserved
        self.launcher.set_draft("lead", "")
        self.assertEqual(
            self.launcher.recheck(),
            {"assign:1": "stale", "escalation:1:lead:1:0": "sent"},
        )
        self.assertEqual(self.launcher.recheck(), {"assign:1": "stale"})
        self.assertEqual(self.turns(), 1)

    def test_a_prompt_nobody_asked_for_is_held(self):
        self.launch(mode="early-prompt")
        deadline = time.monotonic() + 5
        while not self.launcher.held_prompts("lead") and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(self.launcher.held_prompts("lead"))
        self.assertEqual(self.wake(), "deferred")
        self.assertEqual(self.turns(), 0)
        self.assertFalse([m for m in self.received() if "method" not in m])

    def test_other_versions_are_refused(self):
        self.launcher.pinned = "0.181.0"
        with self.assertRaises(Denied) as caught:
            self.launch()
        self.assertEqual(caught.exception.reason, "unsupported-version")
        self.assertIsNone(self.identity.current("lead"))


if __name__ == "__main__":
    unittest.main()
