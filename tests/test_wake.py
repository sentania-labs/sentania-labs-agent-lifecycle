"""The candidate wake and the metrics export, against fixtures only."""

import contextlib
import json
import os
import tempfile
import threading
import unittest

from agent_lifecycle.observer import Observer
from agent_lifecycle.wake import CodexAppServerWake, Refused, WakingTransport


def waiting(key, recipient):
    return True


class Client:
    atomic_guard = True

    def __init__(self):
        self.calls, self.error = [], None
        self.state = {
            "threadId": "th",
            "generation": "g1",
            "exclusive": True,
            "activeTurnId": None,
            "pendingPrompt": False,
            "draft": False,
        }

    def version(self):
        return "pinned"

    def hold(self, thread):
        return contextlib.nullcontext()

    def thread_state(self, thread):
        return dict(self.state)

    def check(self, guard):
        """The dispatch-time guard: every field must still hold."""
        if any(self.state[key] != value for key, value in guard.items()):
            raise Refused

    def turn_start(self, thread, text, guard):
        self.check(guard)
        self.calls.append(("start", thread))
        if self.error:
            raise self.error

    def turn_steer(self, thread, turn, text, guard):
        self.check(guard)
        self.calls.append(("steer", thread, turn))


class WakeTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name
        self.client = Client()
        self.wake = self.make()

    def make(self, enabled=True):
        path = os.path.join(self.directory, "wakes.db")
        wake = CodexAppServerWake(
            self.client, path, "pinned", enabled=enabled, eligible=waiting
        )
        wake.bind("lead", "th", "g1")
        self.addCleanup(wake.close)
        return wake

    def test_off_by_default(self):
        self.assertEqual(
            self.make(enabled=False).wake("k", "lead", "g1"), "unsupported"
        )
        self.assertEqual(self.client.calls, [])

    def test_prompt_and_draft_defer_then_send_once(self):
        for field in ("pendingPrompt", "draft"):
            self.client.state[field] = True
            self.assertEqual(self.wake.wake("k", "lead", "g1"), "deferred")
            self.client.state[field] = None  # unknown is not clear
            self.assertEqual(self.wake.recheck(), {"k": "deferred"})
            self.client.state[field] = False
        self.assertEqual(self.client.calls, [])
        self.assertEqual(self.wake.recheck(), {"k": "sent"})
        self.assertEqual(self.wake.wake("k", "lead", "g1"), "duplicate")
        self.assertEqual(self.client.calls, [("start", "th")])

    def test_stale_and_shared_sessions(self):
        self.assertEqual(self.wake.wake("a", "lead", "g2"), "stale")
        self.client.state["generation"] = "g2"
        self.assertEqual(self.wake.wake("b", "lead", "g1"), "stale")
        self.client.state.update(generation="g1", exclusive=False)
        self.assertEqual(self.wake.wake("c", "lead", "g1"), "unsupported")
        with self.assertRaises(ValueError):
            self.wake.bind("other", "th", "g1")
        self.assertEqual(self.client.calls, [])

    def test_active_turn_is_steered_with_its_id(self):
        self.client.state["activeTurnId"] = "turn-7"
        self.assertEqual(self.wake.wake("k", "lead", "g1"), "sent")
        self.assertEqual(self.client.calls, [("steer", "th", "turn-7")])

    def test_uncertain_is_never_run_again_even_after_restart(self):
        self.client.error = TimeoutError()
        self.assertEqual(self.wake.wake("k", "lead", "g1"), "uncertain")
        self.client.error = None
        again = self.make()
        self.assertEqual(again.wake("k", "lead", "g1"), "uncertain")
        self.assertEqual(again.recheck(), {})
        self.assertEqual(len(self.client.calls), 1)

    def test_concurrent_instances_start_one_turn(self):
        barrier = threading.Barrier(2, timeout=5)
        inspect = self.client.thread_state

        def together(thread):
            state = inspect(thread)
            barrier.wait()  # both have seen a clear session
            return state

        self.client.thread_state = together
        path = os.path.join(self.directory, "wakes.db")
        results = []

        def run():  # a connection belongs to the thread that made it
            wake = CodexAppServerWake(
                self.client, path, "pinned", enabled=True, eligible=waiting
            )
            try:
                wake.bind("lead", "th", "g1")
                results.append(wake.wake("k", "lead", "g1"))
            finally:
                wake.close()

        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(15)
        self.assertEqual(len(results), 2)
        self.assertEqual(results.count("sent"), 1)
        self.assertTrue(set(results) <= {"sent", "duplicate", "uncertain"})
        self.assertEqual(self.client.calls, [("start", "th")])

    def test_late_deferral_cannot_reopen_a_claimed_wake(self):
        for error, expected in ((None, "duplicate"), (TimeoutError(), "uncertain")):
            with self.subTest(expected):
                client, other = Client(), Client()
                other.error = error
                path = os.path.join(self.directory, f"{expected}.db")
                slow, fast = (
                    CodexAppServerWake(
                        c, path, "pinned", enabled=True, eligible=waiting
                    )
                    for c in (client, other)
                )
                self.addCleanup(slow.close)
                self.addCleanup(fast.close)
                slow.bind("lead", "th", "g1")
                fast.bind("lead", "th", "g1")

                def overtaken(thread):
                    fast.wake("k", "lead", "g1")
                    return dict(client.state, draft=True)

                client.thread_state = overtaken
                self.assertEqual(slow.wake("k", "lead", "g1"), expected)
                self.assertEqual(slow.recheck(), {})
                self.assertEqual(len(other.calls), 1)
                self.assertEqual(client.calls, [])

    def test_deferred_wake_does_not_follow_a_rebinding(self):
        self.client.state["draft"] = True
        self.assertEqual(self.wake.wake("k", "lead", "g1"), "deferred")
        for thread, generation in (("th2", "g1"), ("th", "g2"), ("th2", "g2")):
            self.wake.bind("lead", thread, generation)
            self.client.state.update(
                threadId=thread, generation=generation, draft=False
            )
            self.assertEqual(self.wake.recheck(), {"k": "stale"})
            self.assertEqual(self.wake.wake("k", "lead", generation), "stale")
            self.client.state["draft"] = True  # nor may a deferral rewrite it
            self.assertEqual(self.wake.wake("k", "lead", generation), "stale")
        self.assertEqual(self.client.calls, [])
        self.wake.bind("lead", "th", "g1")
        self.client.state.update(threadId="th", generation="g1", draft=False)
        self.assertEqual(self.wake.recheck(), {"k": "sent"})
        self.assertEqual(self.client.calls, [("start", "th")])

    def test_rebinding_during_inspection_sends_nothing(self):
        inspect = self.client.thread_state

        def rebound(thread):
            self.wake.bind("lead", "th2", "g1")
            return inspect(thread)

        self.client.thread_state = rebound
        self.assertEqual(self.wake.wake("k", "lead", "g1"), "stale")
        self.assertEqual(self.client.calls, [])

    def test_without_an_atomic_guard_nothing_is_sent(self):
        self.client.atomic_guard = False
        self.assertEqual(self.wake.wake("k", "lead", "g1"), "unsupported")
        self.assertEqual(self.client.calls, [])

    def test_a_client_that_cannot_be_held_is_unsupported(self):
        self.client.hold = None
        self.assertEqual(self.wake.wake("k", "lead", "g1"), "unsupported")
        self.assertEqual(self.client.calls, [])

    def test_a_draft_appearing_after_inspection_is_refused_at_dispatch(self):
        inspect = self.client.thread_state

        def then_typed(thread):
            state = inspect(thread)
            self.client.state["draft"] = True
            return state

        self.client.thread_state = then_typed
        self.assertEqual(self.wake.wake("k", "lead", "g1"), "deferred")
        self.assertEqual(self.client.calls, [])

    def test_certain_refusal_stays_pending(self):
        self.client.error = Refused()
        self.assertEqual(self.wake.wake("k", "lead", "g1"), "deferred")
        self.client.error = None
        self.assertEqual(self.wake.recheck(), {"k": "sent"})

    def test_unsupported_keeps_work_and_flags_assignments_only(self):
        delivered, flags = [], []

        class Inbox:
            def send(self, recipient, envelope):
                delivered.append(envelope)

        class Router:
            def owed_wake(self, task, attempt, registrar):
                flags.append((task, attempt))

        transport = WakingTransport(Inbox(), None, Router(), object())
        transport.send(
            "w",
            {"type": "assignment", "task": 1, "attempt": 7, "message_key": "a:7"},
        )
        transport.send("l", {"type": "escalation", "task": 1, "message_key": "e:1"})
        self.assertEqual(len(delivered), 2)
        self.assertEqual(flags, [(1, 7)])

    def test_metrics_follow_validated_progress(self):
        record = os.path.join(self.directory, "progress.json")
        state = os.path.join(self.directory, "observer.json")
        path = os.path.join(self.directory, "metrics.prom")
        clock = {"second": 0, "process": None}

        def utc():
            return f"2027-01-01T00:00:{clock['second']:02d}+00:00"

        def observer():
            return Observer(
                record,
                state,
                lambda: float(clock["second"]),
                utc,
                lambda: clock["process"],
            )

        def sweep(watcher, instance, sequence):
            clock["second"] += 1
            fd = os.open(record, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "schema_version": 1,
                        "instance_id": instance,
                        "sequence": sequence,
                        "last_success_utc": utc(),
                    },
                    handle,
                )
            return read(watcher)

        def read(watcher):
            watcher.export(watcher.check(), path)
            with open(path, encoding="ascii") as handle:
                lines = dict(line.split() for line in handle)
            prefix = len("agent_supervisor_")
            return {key[prefix:]: float(value) for key, value in lines.items()}

        watcher = observer()
        unknown = read(watcher)
        for key in (
            "live",
            "sweep_age_seconds",
            "generation",
            "sequence",
            "last_success_timestamp_seconds",
        ):
            self.assertEqual(unknown[key], -1, key)
        clock["process"] = ("running", 1)
        self.assertEqual(sweep(watcher, "a", 1)["generation"], -1)
        first = sweep(watcher, "a", 2)
        second = sweep(watcher, "a", 3)
        self.assertEqual((first["live"], first["valid"]), (1, 1))
        self.assertEqual(second["generation"], first["generation"])
        self.assertTrue(0 < second["generation"] < 2**53)
        self.assertEqual(second["sequence"], 3)
        self.assertGreater(
            second["last_success_timestamp_seconds"],
            first["last_success_timestamp_seconds"],
        )
        clock["process"] = ("exited", 1)
        again = observer()
        gone = read(again)
        self.assertEqual((gone["live"], gone["valid"]), (0, 0))
        for key in ("generation", "sequence", "last_success_timestamp_seconds"):
            self.assertEqual(gone[key], second[key], key)
        clock["process"] = ("running", 2)
        sweep(again, "b", 1)
        replaced = sweep(again, "b", 2)
        self.assertGreater(replaced["generation"], second["generation"])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
