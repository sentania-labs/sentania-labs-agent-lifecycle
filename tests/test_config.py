import os

from agent_lifecycle import config

from .fakes import Case

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ConfigTest(Case):
    def rejected(self, pattern, **changes):
        with self.assertRaisesRegex(config.ConfigError, pattern):
            self.roles(lead=self.entry(**changes))

    def test_four_roles_accepted(self):
        self.assertEqual(
            sorted(self.four_roles()), ["lab-admin", "lead", "slack-responder", "slacker"]
        )

    def test_unsupported_permission_combinations(self):
        self.rejected("does not support sandbox", sandbox="workspace-write")
        self.rejected("pinned", harness="codex", resume="resume")
        self.rejected("only for harness codex", conversation="x")
        self.rejected("unknown sandbox", sandbox="read-only")
        self.rejected("unknown harness", harness="aider")

    def test_unknown_missing_and_mistyped_fields(self):
        self.rejected("unknown field", extra="x")
        self.rejected("enabled must be", enabled="yes")
        self.rejected("unsupported characters", model="--dangerously-skip-permissions")
        entry = self.entry()
        del entry["tab"]
        with self.assertRaisesRegex(config.ConfigError, "missing field"):
            self.roles(lead=entry)

    def test_invalid_paths(self):
        link = os.path.join(self.root, "link")
        os.symlink(self.work, link)
        for path, pattern in (
            ("relative", "normalized absolute"),
            (self.work + "/../work", "normalized absolute"),
            ("/", "root"),
            (os.path.join(self.root, "missing"), "not an existing"),
            (link, "symbolic"),
        ):
            with self.subTest(path=path):
                self.rejected(pattern, cwd=path)

    def test_duplicate_identities(self):
        with self.assertRaisesRegex(config.ConfigError, "share a space and tab"):
            self.roles(lead=self.entry(), other=self.entry())
        path = os.path.join(self.root, "dup.yaml")
        with open(path, "w") as handle:
            handle.write("version: 1\nroles:\n  lead: {}\n  lead: {}\n")
        with self.assertRaisesRegex(config.ConfigError, "duplicate key"):
            config.load(path)

    def test_parse_errors_do_not_quote_the_file(self):
        path = os.path.join(self.root, "bad.yaml")
        with open(path, "w") as handle:
            handle.write("version: 1\nroles: [hunter2\n")
        with self.assertRaises(config.ConfigError) as caught:
            config.load(path)
        self.assertNotIn("hunter2", str(caught.exception))

    def test_example_is_well_formed_and_disabled(self):
        with open(os.path.join(REPO, "examples", "agents.yaml")) as handle:
            text = handle.read()
        # The example's directories are placeholders; substitute a real one.
        for name in ("slack-responder", "slacker", "lab-admin", "lead"):
            text = text.replace(f"/srv/agents/{name}", self.work)
        path = os.path.join(self.root, "example.yaml")
        with open(path, "w") as handle:
            handle.write(text)
        roles = config.load(path)
        self.assertFalse(any(role.enabled for role in roles.values()))
        self.assertEqual(
            {name: role.sandbox for name, role in roles.items()},
            {
                "lead": "unsandboxed",
                "lab-admin": "unsandboxed",
                "slacker": "workspace-write",
                "slack-responder": "workspace-write",
            },
        )
