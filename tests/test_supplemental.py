"""Supplemental correction round: responder policy, state location, stop continuity."""

import itertools
import os
import shlex
import subprocess
import sys

from agent_lifecycle import cli, config

from .fakes import Case

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIN = "11111111-2222-3333-4444-555555555555"
ROLES = ("lead", "lab-admin", "slacker", "slack-responder")


class ResponderPolicy(Case):
    def permitted(self, role, harness, sandbox, approval):
        """The whole intended matrix, stated independently of the implementation."""
        if harness == "claude" and (sandbox, approval) != ("unsandboxed", "on-request"):
            return False
        if approval == "never" and sandbox != "workspace-write":
            return False
        if role in ("slacker", "slack-responder") and sandbox != "workspace-write":
            return False
        return not (role == "slack-responder" and approval != "never")

    def test_every_role_harness_sandbox_and_approval(self):
        for role, harness, sandbox, approval in itertools.product(
            ROLES,
            ("claude", "codex"),
            ("unsandboxed", "workspace-write"),
            ("on-request", "never"),
        ):
            entry = self.entry(
                harness=harness, sandbox=sandbox, approval=approval, resume="fresh"
            )
            with self.subTest(role=role, harness=harness, sandbox=sandbox, approval=approval):
                try:
                    config.parse({"version": 1, "roles": {role: entry}})
                    accepted = True
                except config.ConfigError:
                    accepted = False
                self.assertEqual(accepted, self.permitted(role, harness, sandbox, approval))

    def test_responder_is_launched_and_verified_with_never(self):
        for resume in ({"resume": "fresh"}, {"resume": "resume", "conversation": PIN}):
            with self.subTest(**resume):
                self.core.lose_everything()
                self.core.runs.clear()
                self.state_dir = os.path.join(self.root, "state-" + resume["resume"])
                roles = self.roles(
                    slack_responder=self.entry(
                        harness="codex", sandbox="workspace-write", approval="never", **resume
                    )
                )
                manager = self.started(roles)
                argv = self.core.runs[0]["argv"]
                self.assertEqual(argv[argv.index("--ask-for-approval") + 1], "never")
                result = manager.reconcile()
                self.assertEqual(self.condition(result, "slack-responder"), "running")


class StateLocation(Case):
    def home(self, mode=0o750):
        home = os.path.join(self.root, "home")
        for path in (home, os.path.join(home, ".local"), os.path.join(home, ".local", "state")):
            os.mkdir(path)
            os.chmod(path, 0o775)
        os.chmod(home, mode)
        return home

    def stop_with_defaults(self, home):
        path = os.path.join(self.root, "agents.yaml")
        with open(path, "w") as handle:
            handle.write(
                "version: 1\nroles:\n  lead:\n    harness: claude\n"
                f"    cwd: {self.work}\n    model: m\n    sandbox: unsandboxed\n"
                "    space: ops\n    tab: lead\n    enabled: true\n    resume: fresh\n"
                "    approval: on-request\n"
            )
        return subprocess.run(
            [sys.executable, "-B", "-m", "agent_lifecycle", "stop", "lead",
             "--config", path, "--hc", os.path.join(self.root, "no-hc")],
            cwd=REPO, env={**os.environ, "HOME": home}, capture_output=True, timeout=60,
        ).returncode

    def modes(self, home):
        return [os.stat(os.path.join(home, p)).st_mode for p in (".local", ".local/state")]

    def test_default_works_beside_group_writable_local_directories(self):
        home = self.home()
        before = self.modes(home)
        # 3 is "Core unavailable": the stop was stored and only hc is missing.
        self.assertEqual(self.stop_with_defaults(home), 3)
        self.assertEqual(self.modes(home), before)

    def test_validation_is_not_weakened(self):
        self.assertEqual(self.stop_with_defaults(self.home(mode=0o775)), 2)

    def test_unit_and_cli_use_the_same_location(self):
        with open(os.path.join(REPO, "systemd", "agent-lifecycle.service")) as handle:
            line = next(x for x in handle if x.startswith("ExecStart="))
        words = shlex.split(line.split("=", 1)[1])
        default = cli.parser().parse_args(["status"]).state_dir
        self.assertEqual(words[words.index("--state-dir") + 1].replace("%h", "~"), default)


class StopContinuity(Case):
    def renamed_and_moved(self):
        return self.roles(boss=self.entry(tab="elsewhere"))

    def assert_no_new_launch(self, roles, name, count=1):
        for _ in range(3):
            self.clock.now += 10_000
            result = self.manager(roles).reconcile()
        self.assertEqual(self.condition(result, name), "migration-required")
        self.assertEqual(len(self.core.runs), count)

    def test_rename_and_move_cannot_escape_a_stop(self):
        self.started().stop("lead")
        self.assert_no_new_launch(self.renamed_and_moved(), "boss")

    def test_nor_by_also_changing_directory_and_harness(self):
        self.started().stop("lead")
        other = os.path.join(self.root, "other")
        os.mkdir(other)
        roles = self.roles(
            boss=self.entry(tab="elsewhere", cwd=other, harness="codex", resume="fresh")
        )
        self.assert_no_new_launch(roles, "boss")

    def test_reusing_an_existing_name_cannot_escape_a_stop(self):
        both = self.roles(lead=self.entry(), boss=self.entry(tab="boss", enabled=False))
        self.started(both).stop("lead")
        self.assert_no_new_launch(self.renamed_and_moved(), "boss")

    def test_exchanging_two_names_cannot_escape_a_stop(self):
        before = self.roles(lead=self.entry(), boss=self.entry(tab="boss", enabled=False))
        self.started(before).stop("lead")
        after = self.roles(boss=self.entry(tab="new"), lead=self.entry(tab="boss", enabled=False))
        self.assert_no_new_launch(after, "boss")

    def test_start_of_a_moved_stopped_role_needs_migration_first(self):
        self.started().stop("lead")
        moved = self.manager(self.roles(lead=self.entry(tab="elsewhere")))
        self.assertEqual(self.condition(moved.start("lead")), "migration-required")
        self.assertTrue(self.record()["manual_stop"])

    def test_approved_migration_keeps_the_stop_until_start(self):
        self.started().stop("lead")
        manager = self.manager(self.renamed_and_moved())
        self.assertEqual(self.condition(manager.migrate("lead", "boss"), "boss"), "migrated")
        for _ in range(2):
            self.assertEqual(self.condition(manager.reconcile(), "boss"), "stopped")
        self.assertEqual(len(self.core.runs), 1)
        self.assertEqual(self.condition(manager.start("boss"), "boss"), "launching")

    def test_migration_is_refused_while_an_instance_is_owned(self):
        self.started()
        self.core.hidden.update(self.core.live)
        manager = self.manager(self.renamed_and_moved())
        self.assert_no_new_launch(self.renamed_and_moved(), "boss")
        result = manager.migrate("lead", "boss")
        self.assertEqual(self.condition(result, "boss"), "migrate-refused")
        self.assertIsNotNone(self.record()["launch"])
