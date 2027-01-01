"""One group per correction-round finding."""

import json
import os
import signal
import subprocess
import sys
import threading

from agent_lifecycle.herdr import CoreUnavailable, HcCore
from agent_lifecycle.process import Processes
from agent_lifecycle.state import StateError, Store

from .fakes import Case

with open(os.path.join(os.path.dirname(__file__), "fixtures", "hc-0.1.23.json")) as _handle:
    HC_0_1_23 = json.load(_handle)


class F1DuplicateRecovery(Case):
    def omitted(self, manager):
        for _ in range(5):
            self.clock.now += 10_000
            result = manager.reconcile()
        return result

    def test_consecutive_omissions_never_replace(self):
        manager = self.started()
        self.core.hidden.update(self.core.live)
        result = self.omitted(manager)
        self.assertEqual(len(self.core.runs), 1)
        self.assertEqual(self.condition(result), "unobserved")
        self.core.hidden.clear()
        self.assertEqual(self.condition(manager.reconcile()), "running")

    def test_delayed_visibility_of_a_lost_reply(self):
        self.core.run_error = "after"
        self.manager().reconcile()
        self.core.run_error = None
        self.core.hidden.update(self.core.live)
        result = self.omitted(self.manager())
        self.assertEqual(len(self.core.runs), 1)
        self.assertEqual(self.condition(result), "uncertain")
        self.core.hidden.clear()
        self.assertEqual(self.condition(self.manager().reconcile()), "running")

    def test_lost_reply_with_nothing_visible_is_never_retried(self):
        self.core.run_error = "before"
        self.manager().reconcile()
        self.core.run_error = None
        self.assertEqual(self.condition(self.omitted(self.manager())), "uncertain")
        self.assertEqual(self.core.runs, [])
        self.assertIsNotNone(self.record()["launch"])

    def test_concurrent_reconciliation_during_an_omission(self):
        self.started()
        self.core.hidden.update(self.core.live)
        self.clock.now += 10_000

        def work():
            for _ in range(3):
                self.manager().reconcile()

        threads = [threading.Thread(target=work) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(self.core.runs), 1)


class F2ReplacementSafeStop(Case):
    def test_replacement_between_verification_and_termination_survives(self):
        manager = self.started()
        address = self.only_terminal().address
        replacement = {}

        def replace():
            if replacement:
                return
            self.core.finish(address)
            self.core.finished.clear()
            self.core.put(address, argv=("vim",), cwd=self.work)
            replacement["pid"] = self.core.live[address].pid

        self.core.before_signal = self.procs.before_signal = replace
        manager.stop("lead")
        self.assertTrue(replacement, "the race was not exercised")
        self.assertIn(address, self.core.live)
        self.assertIn(replacement["pid"], self.procs.table)
        self.assertEqual(self.core.kills, [])


class F1PositiveEvidence(Case):
    """What does permit replacement, and what the operator can do otherwise."""

    def test_dead_verified_process_is_replaced(self):
        manager = self.started()
        self.core.lose_everything()
        self.assertEqual(self.condition(manager.reconcile()), "launching")

    def test_reboot_is_replaced_even_if_never_verified(self):
        self.manager().reconcile()
        self.core.lose_everything()
        self.procs.boot = "boot-2"
        self.assertEqual(self.condition(self.manager().reconcile()), "launching")

    def test_finished_record_settles_an_unverified_launch(self):
        self.core.run_error = "after"
        self.manager().reconcile()
        self.core.run_error = None
        self.core.finish(self.only_terminal().address)
        self.assertEqual(self.condition(self.manager().reconcile()), "launching")

    def test_release_needs_the_instance_to_be_gone(self):
        manager = self.started()
        self.core.hidden.update(self.core.live)
        self.assertEqual(self.condition(manager.release("lead")), "release-refused")
        self.core.lose_everything()
        self.core.run_error = "before"
        manager.reconcile()
        self.core.run_error = None
        self.assertEqual(self.condition(manager.reconcile()), "launch-pending")
        self.assertEqual(self.condition(manager.release("lead")), "released")
        self.assertEqual(self.condition(manager.reconcile()), "launching")


class F2RealProcess(Case):
    def test_only_the_recorded_process_is_signalled(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        procs = Processes()
        identity = {
            "boot": procs.boot_id(),
            "pid": child.pid,
            "start": procs.inspect(child.pid).start,
        }
        procs.terminate({**identity, "start": identity["start"] + 1})
        self.assertIsNone(child.poll())
        self.assertIs(procs.alive(identity), True)
        procs.terminate(identity)
        self.assertEqual(child.wait(10), -signal.SIGTERM)
        self.assertIs(procs.alive(identity), False)


class F3PersistentStopIdentity(Case):
    def test_disappearance_reappearance_and_restart(self):
        manager = self.started()
        token = self.record()["launch"]["token"]
        self.procs.ignores_signal = True
        self.core.hidden.update(self.core.live)
        self.assertEqual(self.condition(manager.stop("lead")), "stop-pending")
        for _ in range(3):
            self.clock.now += 10_000
            self.assertEqual(self.condition(self.manager().reconcile()), "stop-pending")
        self.assertEqual(self.record()["launch"]["token"], token)
        self.core.hidden.clear()
        self.procs.ignores_signal = False
        self.manager().reconcile()
        self.assertEqual(self.condition(self.manager().reconcile()), "stopped")
        self.assertEqual(len(self.core.runs), 1)

    def test_disabled_role_keeps_ownership_until_proven_gone(self):
        self.started()
        token = self.record()["launch"]["token"]
        disabled = self.roles(lead=self.entry(enabled=False))
        self.core.hidden.update(self.core.live)
        for _ in range(3):
            self.manager(disabled).reconcile()
        self.assertEqual(self.record()["launch"]["token"], token)
        self.core.hidden.clear()
        self.assertEqual(self.condition(self.manager().reconcile()), "running")
        self.assertEqual(len(self.core.runs), 1)

    def test_removed_role_stays_stop_pending(self):
        manager = self.started()
        self.procs.ignores_signal = True
        manager.stop("lead")
        other = self.roles(other=self.entry(tab="other", enabled=False))
        self.assertEqual(self.condition(self.manager(other).reconcile()), "stop-pending")

    def test_stop_of_an_uncertain_launch_stays_pending(self):
        self.core.run_error = "before"
        self.manager().reconcile()
        self.clock.now += 10_000
        self.assertEqual(self.condition(self.manager().stop("lead")), "stop-pending")
        self.assertIsNotNone(self.record()["launch"])


class F4UntrustedObservations(Case):
    good = {
        "address": "t1",
        "state": "live",
        "labels": {},
        "foreground": {"pid": 5, "argv": ["sh"], "cwd": "/"},
        "status": None,
    }

    def client(self, listing, records):
        def call(*args):
            body = listing if args[0] == "ls" else records.get(args[-1])
            code = 3 if body is None else 0
            return subprocess.CompletedProcess(args, code, json.dumps(body).encode(), b"")

        core = HcCore()
        core._call = call
        return core

    def test_good_inventory_is_accepted(self):
        core = self.client([{"address": "t1"}], {"t1": self.good})
        self.assertEqual([t.address for t in core.terminals()], ["t1"])

    def test_bad_inventory_is_never_read_as_absence(self):
        one = [{"address": "t1"}]
        cases = {
            "duplicate address": (one * 2, {"t1": self.good}),
            "listed but not found": (one, {}),
            "other address returned": (one, {"t1": {**self.good, "address": "t2"}}),
            "partial wrapper": ({"terminals": [], "truncated": True}, {}),
            "malformed address": ([{"address": "t1 t2"}], {}),
        }
        for field, value in (
            ("labels", []),
            ("labels", None),
            ("labels", {"role": 5}),
            ("foreground", ""),
            ("foreground", []),
            ("foreground", {}),
            ("foreground", {"pid": 5, "argv": None, "cwd": "/"}),
            ("foreground", {"pid": -1, "argv": ["sh"], "cwd": "/"}),
            ("foreground", {"pid": True, "argv": ["sh"], "cwd": "/"}),
            ("status", []),
        ):
            cases[f"{field}={value!r}"] = (one, {"t1": {**self.good, field: value}})
        for field in ("labels", "foreground"):
            record = {k: v for k, v in self.good.items() if k != field}
            cases[f"missing {field}"] = (one, {"t1": record})
        for name, (listing, records) in cases.items():
            with self.subTest(name), self.assertRaises(CoreUnavailable):
                self.client(listing, records).terminals()

    def test_hc_0_1_23_listings(self):
        for name, listing in HC_0_1_23["ls"].items():
            with self.subTest(name):
                core = self.client(listing, HC_0_1_23["get"])
                self.assertEqual([t.address for t in core.terminals()], ["t1"])
        for name, listing in HC_0_1_23["ls_malformed"].items():
            with self.subTest(name), self.assertRaises(CoreUnavailable):
                self.client(listing, HC_0_1_23["get"]).terminals()

    def test_hidden_finished_is_not_evidence_of_termination(self):
        self.core.run_error = "before"
        self.manager().reconcile()
        launch = self.record()["launch"]
        self.core.run_error = None
        self.core.terminals = self.client(
            {"terminals": [], "hidden_finished": 3}, {}
        ).terminals
        self.clock.now += 10_000
        self.assertEqual(self.condition(self.manager().reconcile()), "uncertain")
        self.assertEqual(self.record()["launch"], launch)
        self.assertEqual(self.core.runs, [])

    def test_core_pid_must_match_the_real_process(self):
        manager = self.manager()
        manager.reconcile()
        pid = self.only_terminal().pid
        self.procs.spawn(pid, ("something", "else"))
        self.assertEqual(self.condition(manager.reconcile()), "ambiguous")
        self.assertIsNone(self.record()["launch"].get("process"))


class F5CompleteStateValidation(Case):
    def test_malformed_second_role_blocks_every_side_effect(self):
        roles = self.roles(lead=self.entry(), other=self.entry(tab="other"))
        self.manager(roles).stop("other")
        path = Store(self.state_dir).path
        with open(path) as handle:
            good = json.load(handle)
        record = good["roles"]["other"]
        for name, bad in (
            ("not a mapping", []),
            ("missing field", {k: v for k, v in record.items() if k != "manual_stop"}),
            ("wrong type", {**record, "manual_stop": "no"}),
            ("bad launch", {**record, "launch": {"token": "x"}}),
            ("unknown field", {**record, "extra": 1}),
            ("not finite", {**record, "next_retry_at": float("nan")}),
        ):
            with self.subTest(name):
                good["roles"]["other"] = bad
                with open(path, "w") as handle:
                    json.dump(good, handle)
                with open(path) as handle:
                    before = handle.read()
                with self.assertRaises(StateError):
                    self.manager(roles).reconcile()
                self.assertEqual(self.core.runs, [])
                with open(path) as handle:
                    self.assertEqual(handle.read(), before)

    def test_duplicate_json_keys_are_corruption(self):
        self.manager().stop("lead")
        path = Store(self.state_dir).path
        with open(path) as handle:
            text = handle.read()
        with open(path, "w") as handle:
            handle.write(text.replace('"manual_stop": true', '"manual_stop": true, "manual_stop": false'))
        with self.assertRaises(StateError):
            self.manager().reconcile()
        self.assertEqual(self.core.runs, [])


class F6StateAndLockIntegrity(Case):
    def refused(self):
        with self.assertRaises(StateError):
            self.manager().reconcile()
        self.assertEqual(self.core.runs, [])

    def test_writable_ancestor(self):
        parent = os.path.join(self.root, "shared")
        os.mkdir(parent)
        os.chmod(parent, 0o777)
        self.state_dir = os.path.join(parent, "state")
        self.refused()

    def test_symlinked_ancestor(self):
        real = os.path.join(self.root, "real")
        os.mkdir(real, 0o700)
        os.symlink(real, os.path.join(self.root, "alias"))
        self.state_dir = os.path.join(self.root, "alias", "state")
        self.refused()

    def test_lock_mode_and_type(self):
        os.mkdir(self.state_dir, 0o700)
        lock = os.path.join(self.state_dir, "lock")
        with open(lock, "w"):
            pass
        os.chmod(lock, 0o644)
        self.refused()
        os.unlink(lock)
        os.mkfifo(lock, 0o600)
        self.refused()

    def test_replacing_the_lock_file_does_not_split_the_lock(self):
        first, second = Store(self.state_dir), Store(self.state_dir)
        entered = threading.Event()

        def contend():
            with second.lock():
                entered.set()

        with first.lock():
            lock = os.path.join(self.state_dir, "lock")
            os.unlink(lock)
            os.close(os.open(lock, os.O_CREAT, 0o600))
            thread = threading.Thread(target=contend)
            thread.start()
            self.assertFalse(entered.wait(0.3))
        thread.join(5)
        self.assertTrue(entered.is_set())

    def test_swapped_directory_stops_writes(self):
        store = Store(self.state_dir)
        with store.lock():
            data = store.load()
            os.rename(self.state_dir, self.state_dir + ".old")
            os.mkdir(self.state_dir, 0o700)
            with self.assertRaises(StateError):
                store.save(data)


class F7RenamedRoleCollision(Case):
    def assert_blocked(self, roles, name):
        for _ in range(3):
            self.clock.now += 10_000
            result = self.manager(roles).reconcile()
        self.assertIn(
            self.condition(result, name), ("ambiguous", "occupied", "migration-required")
        )
        self.assertEqual(len(self.core.runs), 1)

    def test_rename_while_visible(self):
        self.started()
        self.assert_blocked(self.roles(boss=self.entry()), "boss")

    def test_rename_while_omitted(self):
        self.started()
        self.core.hidden.update(self.core.live)
        self.assert_blocked(self.roles(boss=self.entry()), "boss")

    def test_removal_then_reassignment_of_the_seat(self):
        self.started()
        self.core.hidden.update(self.core.live)
        self.manager(self.roles(other=self.entry(tab="other", enabled=False))).reconcile()
        self.assert_blocked(self.roles(boss=self.entry()), "boss")

    def test_moved_role_still_holds_its_old_seat(self):
        self.started()
        self.core.hidden.update(self.core.live)
        moved = self.roles(lead=self.entry(tab="elsewhere"), boss=self.entry())
        self.assert_blocked(moved, "boss")

    def test_rename_cannot_shed_a_manual_stop(self):
        self.started().stop("lead")
        result = self.manager(self.roles(boss=self.entry())).reconcile()
        self.assertEqual(self.condition(result, "boss"), "migration-required")
        self.assertEqual(len(self.core.runs), 1)

    def test_unmanaged_terminal_in_the_seat_blocks(self):
        self.core.put(
            labels={"herdr.space": "ops", "herdr.tab": "lead"}, argv=("sh",), cwd=self.work
        )
        self.assertEqual(self.condition(self.manager().reconcile()), "ambiguous")
        self.assertEqual(self.core.runs, [])


class StandingRequirements(Case):
    def test_restricted_roles_on_every_harness(self):
        from agent_lifecycle import config

        for role in ("slacker", "slack_responder"):
            with self.subTest(role), self.assertRaisesRegex(config.ConfigError, "workspace-write"):
                self.roles(**{role: self.entry(harness="codex", resume="fresh")})

    def test_pinned_codex_conversation_is_resumed_and_verified(self):
        pin = "11111111-2222-3333-4444-555555555555"
        roles = self.roles(
            slacker=self.entry(
                harness="codex", sandbox="workspace-write", resume="resume", conversation=pin
            )
        )
        manager = self.started(roles)
        self.assertEqual(self.core.runs[0]["argv"][-2:], ["resume", pin])
        self.assertEqual(self.condition(manager.reconcile(), "slacker"), "running")
