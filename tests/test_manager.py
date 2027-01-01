import json
import os
import stat
import threading

from agent_lifecycle.state import StateError, Store

from .fakes import Case


class ColdBootAndRecoveryTest(Case):
    def test_cold_boot_launches_four_roles_once(self):
        manager = self.manager(self.four_roles())
        manager.reconcile()
        result = manager.reconcile()
        self.assertEqual(len(self.core.runs), 4)
        self.assertEqual({r["condition"] for r in result["roles"].values()}, {"running"})
        for run in self.core.runs:
            self.assertIsInstance(run["argv"], list)
            joined = " ".join(run["argv"])
            self.assertNotIn("dangerously-skip", joined)
            self.assertNotIn("bypass", joined)

    def test_core_outage_changes_nothing_then_keeps_survivors(self):
        manager = self.started()
        self.core.down = True
        self.assertEqual(self.condition(manager.reconcile()), "core-down")
        self.core.down = False
        result = manager.reconcile()
        self.assertEqual(self.condition(result), "running")
        self.assertIn("core-recovered", [e["kind"] for e in result["events"]])
        self.assertEqual(len(self.core.runs), 1)

    def test_core_loss_resumes_the_conversation(self):
        manager = self.started()
        self.core.down = True
        manager.reconcile()
        self.core.down = False
        self.core.lose_everything()
        self.assertEqual(self.condition(manager.reconcile()), "launching")
        first, second = (run["argv"] for run in self.core.runs)
        self.assertEqual(first[-2], "--session-id")
        self.assertEqual(second[-2:], ["--resume", first[-1]])
        result = manager.reconcile()
        self.assertIn("recovered", [e["kind"] for e in result["events"]])

    def test_fresh_policy_never_resumes(self):
        manager = self.started(self.roles(lead=self.entry(resume="fresh")))
        self.core.lose_everything()
        manager.reconcile()
        first, second = (run["argv"] for run in self.core.runs)
        self.assertEqual(second[-2], "--session-id")
        self.assertNotEqual(first[-1], second[-1])

    def test_reused_address_is_not_ours_and_is_left_alone(self):
        manager = self.started()
        address = self.only_terminal().address
        self.core.lose_everything()
        self.core.put(address, argv=("bash",), cwd=self.work, pid=4242)
        manager.reconcile()
        manager.reconcile()
        self.assertEqual(len(self.core.runs), 2)
        manager.stop("lead")
        self.assertNotIn(4242, self.procs.signalled)
        self.assertIn(address, self.core.live)

    def test_same_directory_different_agents(self):
        stranger = self.core.put(argv=("claude",), cwd=self.work, app="claude")
        manager = self.started()
        self.assertEqual(self.condition(manager.reconcile()), "running")
        self.assertEqual(len(self.core.runs), 1)
        manager.stop("lead")
        self.assertEqual(list(self.core.live), [stranger])


class IdentityTest(Case):
    def assert_stops_safely(self, manager, count):
        for _ in range(3):
            self.clock.now += 1000
            result = manager.reconcile()
            self.assertEqual(self.condition(result), "ambiguous")
        self.assertEqual(len(self.core.runs), count)
        manager.stop("lead")
        self.assertEqual(self.procs.signalled, [])

    def test_each_identity_field_is_checked(self):
        manager = self.started()
        terminal = self.only_terminal()
        labels = terminal.labels
        changes = {
            "role": {"labels": {**labels, "role": "lab-admin"}},
            "space": {"labels": {**labels, "herdr.space": "other"}},
            "tab": {"labels": {**labels, "herdr.tab": "other"}},
            "token": {"labels": {**labels, "lifecycle.instance": "forged"}},
            "cwd": {"cwd": self.root},
            "app": {"app": "codex"},
            "process": {"argv": ("bash",)},
            "conversation": {"argv": terminal.argv[:-1] + ("someone-else",)},
            "model": {"argv": tuple("m2" if a == "model-a" else a for a in terminal.argv)},
            "pid": {"pid": 9},
            "no pid": {"pid": None},
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.core.live[terminal.address] = terminal
                self.core.change(terminal.address, **change)
                self.assertEqual(self.condition(manager.reconcile()), "ambiguous")
        self.assertEqual(len(self.core.runs), 1)
        self.assertEqual(self.procs.signalled, [])

    def test_conflicting_duplicate_claim(self):
        manager = self.started()
        terminal = self.only_terminal()
        self.core.put(labels=dict(terminal.labels), argv=terminal.argv, cwd=self.work)
        self.assert_stops_safely_while_stopping_is_pending(manager)

    def assert_stops_safely_while_stopping_is_pending(self, manager):
        self.assertEqual(self.condition(manager.reconcile()), "ambiguous")
        self.assertEqual(self.condition(manager.stop("lead")), "stop-pending")
        self.assertEqual((len(self.core.runs), self.procs.signalled), (1, []))

    def test_unknown_terminal_claiming_the_role(self):
        self.core.put(labels={"role": "lead"}, argv=("claude",), cwd=self.work)
        self.assert_stops_safely(self.manager(), 0)

    def test_conversation_resumed_elsewhere(self):
        manager = self.started()
        conversation = self.only_terminal().argv[-1]
        self.core.lose_everything()
        self.core.put(argv=("claude", "--resume", conversation), cwd=self.work)
        for _ in range(3):
            self.assertEqual(self.condition(manager.reconcile()), "ambiguous")
        self.assertEqual(len(self.core.runs), 1)

    def test_node_launcher_is_recognised(self):
        self.manager().reconcile()
        terminal = self.only_terminal()
        argv = ("/usr/bin/node", *terminal.argv)
        self.core.change(terminal.address, argv=argv)
        self.procs.spawn(terminal.pid, argv)
        self.assertEqual(self.condition(self.manager().reconcile()), "running")

    def test_config_drift_is_not_silently_adopted(self):
        self.started()
        changed = self.manager(self.roles(lead=self.entry(model="model-b")))
        self.assertEqual(self.condition(changed.reconcile()), "ambiguous")
        self.assertEqual(len(self.core.runs), 1)


class SingleInstanceTest(Case):
    def test_concurrent_reconciliation(self):
        roles = self.four_roles()
        barrier = threading.Barrier(12)
        errors = []

        def work():
            try:
                barrier.wait()
                self.manager(roles).reconcile()
            except Exception as error:
                errors.append(error)

        threads = [threading.Thread(target=work) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(sorted(r["labels"]["role"] for r in self.core.runs), sorted(roles))

    def test_lost_launch_reply_is_adopted_not_duplicated(self):
        self.core.run_error = "after"
        self.assertEqual(self.condition(self.manager().reconcile()), "launch-failed")
        self.core.run_error = None
        self.assertEqual(self.condition(self.manager().reconcile()), "running")
        self.assertEqual(len(self.core.runs), 1)

    def test_launch_that_never_reached_core_is_retried(self):
        self.core.run_error = "not-started"
        manager = self.manager()
        self.assertEqual(self.condition(manager.reconcile()), "launch-failed")
        self.core.run_error = None
        self.assertEqual(self.condition(manager.reconcile()), "launching")
        self.assertEqual(self.record()["failures"], 1)

    def test_lost_state_does_not_duplicate(self):
        self.manager().reconcile()
        os.unlink(Store(self.state_dir).path)
        self.assertEqual(self.condition(self.manager().reconcile()), "ambiguous")
        self.assertEqual(len(self.core.runs), 1)


class ManualStopTest(Case):
    def test_stop_persists_across_manager_and_core_restarts(self):
        first = self.started()
        self.assertEqual(self.condition(first.stop("lead")), "stopped")
        self.assertEqual(len(self.procs.signalled), 1)
        self.core.down = True
        self.manager().reconcile()
        self.core.down = False
        for _ in range(3):
            self.clock.now += 1000
            self.assertEqual(self.condition(self.manager().reconcile()), "stopped")
        self.assertEqual(len(self.core.runs), 1)
        self.assertEqual(self.condition(self.manager().start("lead")), "launching")
        self.assertFalse(self.record()["manual_stop"])

    def test_stop_while_core_is_down_is_enforced_on_recovery(self):
        manager = self.started()
        self.core.down = True
        manager.stop("lead")
        self.assertTrue(self.record()["manual_stop"])
        self.core.down = False
        self.assertEqual(self.condition(manager.reconcile()), "stopped")
        self.assertEqual(len(self.procs.signalled), 1)

    def test_disabled_role_is_never_launched_and_start_keeps_the_stop(self):
        disabled = self.manager(self.roles(lead=self.entry(enabled=False)))
        disabled.stop("lead")
        self.assertEqual(self.condition(disabled.start("lead")), "disabled")
        self.assertTrue(self.record()["manual_stop"])
        self.assertEqual(self.core.runs, [])


class RetryTest(Case):
    def test_backoff_exhaustion_and_operator_reset(self):
        manager = self.manager()
        manager.reconcile()
        delays = []
        for _ in range(10):
            manager.reconcile()
            self.core.lose_everything()
            result = manager.reconcile()
            if self.condition(result) == "backoff":
                delays.append(self.record()["next_retry_at"] - self.clock.now)
                self.clock.now = self.record()["next_retry_at"]
                manager.reconcile()
            if self.condition(result) == "exhausted":
                break
        self.assertEqual(delays, [10, 20])
        self.assertEqual(len(self.core.runs), 4)
        self.clock.now += 10_000
        self.assertEqual(self.condition(self.manager().reconcile()), "exhausted")
        self.assertEqual(self.condition(manager.start("lead")), "launching")
        self.assertEqual(self.record()["failures"], 0)

    def test_delay_is_capped_and_jittered(self):
        low, high = self.manager(jitter=lambda: 0.0), self.manager(jitter=lambda: 1.0)
        self.assertEqual([high._delay(n) for n in (1, 2, 3, 4, 9)], [0, 10, 20, 25, 25])
        self.assertEqual(low._delay(9), 12.5)

    def test_failures_clear_only_after_a_healthy_period(self):
        manager = self.started()
        self.core.lose_everything()
        manager.reconcile()
        manager.reconcile()
        self.assertEqual(self.record()["failures"], 1)
        self.clock.now += 101
        manager.reconcile()
        self.assertEqual(self.record()["failures"], 0)


class ReportingTest(Case):
    def test_blocked_prompt_is_reported_once_and_never_answered(self):
        manager = self.manager()
        manager.reconcile()
        address = self.only_terminal().address
        self.core.change(address, status="blocked")
        first = manager.reconcile()
        second = manager.reconcile()
        self.assertEqual(self.condition(first), "blocked")
        self.assertIn("answer the prompt", first["roles"]["lead"]["action"])
        self.assertEqual([e["kind"] for e in first["events"]], ["blocked"])
        self.assertEqual(second["events"], [])
        self.assertEqual((len(self.core.runs), self.procs.signalled), (1, []))
        self.core.change(address, status="working")
        self.assertEqual([e["kind"] for e in manager.reconcile()["events"]], ["recovered"])

    def test_quiet_or_working_is_never_stalled_by_time(self):
        manager = self.manager()
        manager.reconcile()
        address = self.only_terminal().address
        for status in (None, "idle", "working", "done"):
            self.core.change(address, status=status)
            self.clock.now += 10**7
            self.assertEqual(self.condition(manager.reconcile()), "running")

    def test_explicit_error_is_reported(self):
        manager = self.manager()
        manager.reconcile()
        self.core.change(self.only_terminal().address, status="error")
        self.assertEqual(self.condition(manager.reconcile()), "error")

    def test_state_holds_no_terminal_content(self):
        self.core.put(labels={"role": "lead"}, argv=("tool", "--token=hunter2"), cwd="/")
        result = self.manager().reconcile()
        with open(Store(self.state_dir).path) as handle:
            saved = handle.read()
        self.assertNotIn("hunter2", saved + json.dumps(result))


class DryRunAndStateTest(Case):
    def test_dry_run_writes_and_changes_nothing(self):
        result = self.manager(dry_run=True).reconcile()
        self.assertEqual(result["planned"], [{"role": "lead", "do": "launch"}])
        self.assertEqual(self.core.runs, [])
        self.assertFalse(os.path.exists(self.state_dir))

    def test_dry_run_stop_does_not_signal_or_persist(self):
        self.manager().reconcile()
        result = self.manager(dry_run=True).stop("lead")
        self.assertEqual(result["planned"][0]["do"], "terminate")
        self.assertEqual(self.procs.signalled, [])
        self.assertFalse(self.record()["manual_stop"])

    def test_state_is_private(self):
        self.manager().reconcile()
        self.assertEqual(stat.S_IMODE(os.stat(self.state_dir).st_mode), 0o700)
        path = Store(self.state_dir).path
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_corrupt_or_exposed_state_is_refused_not_reset(self):
        self.manager().stop("lead")
        path = Store(self.state_dir).path
        os.chmod(path, 0o644)
        with self.assertRaises(StateError):
            self.manager().reconcile()
        os.chmod(path, 0o600)
        with open(path, "w") as handle:
            handle.write("{truncated")
        with self.assertRaises(StateError):
            self.manager().reconcile()
        self.assertEqual(self.core.runs, [])
