"""The broker runtime on disposable fixtures. Ownership by root is simulated.

Files are really owned by whoever runs the tests, who plays the broker;
`FakeSystem` reports the manifest, the bindings and their directory as root's.
tests/test_broker_feed.py proves the same with real, separate uids.
"""

import contextlib
import hashlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from agent_lifecycle import runtime
from agent_lifecycle.observer import Observer
from agent_lifecycle.supervision import Denied

try:
    from routing import CommitmentRouter, FileBindings, StaticBindings
except ImportError:
    CommitmentRouter = None

UID = os.getuid() + 1000
TOKEN = "disposable-lead-token"


def reader_group():
    """A group other than our own where we have one, to show it is inherited."""
    others = [g for g in os.getgroups() if g not in (0, os.getegid())]
    return others[0] if others else os.getegid()


class FakeSystem(runtime.System):
    platform = "linux"

    def __init__(self, root, group):
        self.anchor = root
        self.ids = (os.getuid(),) * 3
        self.group = group + 1  # the broker's own group, never the readers'
        self.held = 0
        self.root_owned = set()

    def uids(self):
        return self.ids

    def egid(self):
        return self.group

    def capabilities(self):
        return self.held

    def lstat(self, path):
        info = os.lstat(path)
        if path not in self.root_owned:
            return info
        fields = list(info)
        fields[stat.ST_UID] = fields[stat.ST_GID] = 0
        return os.stat_result(fields)

    def filesystem(self, fd):
        return "ext4"  # SYNTHETIC: wherever the temporary directory really is

    def bindings(self, path):
        return FileBindings(path, trusted_uid=os.getuid(), root=self.anchor)


class Fixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = os.path.realpath(directory.name)
        self.gid = reader_group()
        self.system = FakeSystem(self.root, self.gid)
        self.now = 1000000.0

        self.state = self.mkdir("state", 0o700)
        self.feed = self.mkdir("feed", 0o750)
        os.chown(self.feed, -1, self.gid)
        os.chmod(self.feed, 0o2750)
        self.token = self.write("ops.token", TOKEN + "\n", 0o600)
        self.digest = hashlib.sha256(TOKEN.encode()).hexdigest()
        self.bindings = self.write(
            "bindings.json",
            json.dumps(
                {"roles": {"ops": {"lead": "lead", "token_sha256": self.digest}}}
            ),
            0o644,
        )
        self.system.root_owned |= {self.root, self.bindings}
        self.data = {
            "version": 1,
            "broker_uid": os.getuid(),
            "state_dir": self.state,
            "export_dir": self.feed,
            "export_gid": self.gid,
            "routing_bindings": self.bindings,
            "teams": {
                "ops": {"lead": "lead", "workers": ["slacker"], "token_file": self.token}
            },
            "roles": {"slacker": {"uid": UID}},
        }

    def mkdir(self, name, mode):
        path = os.path.join(self.root, name)
        os.mkdir(path)
        os.chmod(path, mode)
        return path

    def write(self, name, text, mode):
        path = os.path.join(self.root, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(path, mode)
        return path

    def manifest_path(self):
        path = self.write("runtime.json", json.dumps(self.data), 0o644)
        self.system.root_owned.add(path)
        return path

    def manifest(self):
        return runtime.load(self.manifest_path(), self.system)

    def refused(self, reason, call):
        with self.assertRaises(Denied) as caught:
            call()
        self.assertEqual(caught.exception.reason, reason)

    def main(self, mode="--check"):
        path = self.manifest_path()
        out, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errors):
            code = runtime.main([mode, "--manifest", path], self.system)
        return code, errors.getvalue()


class ManifestTest(Fixture):
    def test_shared_uids_are_refused(self):
        self.data["teams"]["ops"]["workers"].append("other")
        for uid in (UID, os.getuid(), 0):
            self.data["roles"]["other"] = {"uid": uid}
            self.refused("shared-uid", self.manifest)

    def test_unbound_or_doubly_bound_roles_are_refused(self):
        self.data["teams"]["ops"]["workers"] = []
        self.refused("unbound-role", self.manifest)
        self.data["teams"]["ops"]["workers"] = ["slacker", "lead"]
        self.refused("ambiguous-role-binding", self.manifest)

    def test_the_manifest_must_be_roots(self):
        path = self.manifest_path()
        os.chmod(path, 0o664)
        self.refused("untrusted-manifest", lambda: runtime.load(path, self.system))
        os.chmod(path, 0o644)
        self.system.root_owned.remove(path)
        self.refused("untrusted-manifest", lambda: runtime.load(path, self.system))

    def test_root_and_capabilities_are_refused_in_both_modes(self):
        for mode in ("--check", "--shadow"):
            for ids in ((0, 0, 0), (os.getuid(), os.getuid(), 0)):
                self.system.ids = ids
                code, errors = self.main(mode)
                self.assertEqual((code, json.loads(errors)["reason"]), (2, "root-refused"))
            self.system.ids = (os.getuid(),) * 3
            self.system.held = 1 << 7
            code, errors = self.main(mode)
            self.assertEqual(json.loads(errors)["reason"], "capabilities-refused")
            self.system.held = 0
        self.assertEqual(os.listdir(self.state), [])
        self.assertEqual(os.listdir(self.feed), [])


@unittest.skipIf(CommitmentRouter is None, "routing commitments are not on PYTHONPATH")
class CheckTest(Fixture):
    def check(self):
        return runtime.check(self.manifest(), self.system)

    def test_check_writes_nothing(self):
        self.check()
        self.assertEqual(os.listdir(self.state), [])
        self.assertEqual(os.listdir(self.feed), [])

    def test_only_the_named_broker_may_run(self):
        self.data["broker_uid"] = os.getuid() + 1
        self.refused("not-the-broker", self.check)

    def test_bindings_must_be_roots(self):
        self.system.root_owned.remove(self.bindings)
        self.refused("untrusted-bindings", self.check)

    def test_state_and_credentials_must_be_private(self):
        os.chmod(self.token, 0o640)
        self.refused("unsafe-token", self.check)
        os.chmod(self.token, 0o600)
        os.chmod(self.state, 0o750)
        self.refused("unsafe-directory", self.check)

    def test_the_feed_must_be_exactly_setgid_2750_for_readers(self):
        for mode in (0o750, 0o2700, 0o2755, 0o2770):
            os.chmod(self.feed, mode)
            self.refused("unsafe-feed", self.check)
        os.chmod(self.feed, 0o2750)
        self.system.group = self.gid
        self.refused("unsafe-feed", self.check)

    def test_a_token_that_does_not_match_the_binding_is_refused(self):
        self.write("ops.token", "another", 0o600)
        self.refused("unbound-lead", self.check)


@unittest.skipIf(CommitmentRouter is None, "routing commitments are not on PYTHONPATH")
class ShadowTest(Fixture):
    def setUp(self):
        super().setUp()
        self.launches = []
        for target in ("subprocess.Popen", "os.fork", "os.posix_spawn"):
            patcher = mock.patch(target, side_effect=self.launched)
            patcher.start()
            self.addCleanup(patcher.stop)

    def launched(self, *args, **kwargs):
        self.launches.append(args)
        raise AssertionError("shadow started a process")

    def tearDown(self):
        self.assertEqual(self.launches, [])

    def shadow(self):
        self.now += 10
        shadow = runtime.Shadow(
            self.manifest(),
            self.system,
            clock=lambda: self.now,
            monotonic=lambda: self.now,
        )
        self.addCleanup(shadow.close)
        shadow.open()
        return shadow

    def tick(self, shadow):
        self.now += 10
        return shadow.tick()

    def metrics(self):
        with open(os.path.join(self.feed, "metrics.prom"), encoding="ascii") as handle:
            return {k: float(v) for k, v in (line.split() for line in handle)}

    def rows(self):
        db = sqlite3.connect(os.path.join(self.state, "tasks.db"))
        try:
            return {
                table: db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                for table in ("agents", "credentials", "tasks", "attempts", "inbox")
            }
        finally:
            db.close()

    def test_unprivileged_startup_enrolls_nothing_and_publishes(self):
        shadow = self.shadow()
        self.assertEqual(self.tick(shadow)["supervisor"], "unknown")
        self.assertEqual(self.tick(shadow)["supervisor"], "healthy")
        self.assertEqual(set(map(len, self.rows().values())), {0})
        feed = os.stat(os.path.join(self.feed, "metrics.prom"))
        self.assertEqual(stat.S_IMODE(feed.st_mode), 0o640)
        self.assertEqual(feed.st_gid, self.gid)
        self.assertEqual(os.listdir(self.feed), ["metrics.prom"])
        self.assertNotIn("launches.json", os.listdir(self.state))
        for name in os.listdir(self.state):
            mode = os.stat(os.path.join(self.state, name)).st_mode
            self.assertFalse(mode & 0o077, name)
        self.assertEqual(len(self.metrics()), 7)
        self.assertEqual(self.metrics()["agent_supervisor_sequence"], 2)

    def test_restart_raises_the_generation(self):
        first = self.shadow()
        self.tick(first)
        self.tick(first)
        generation = self.metrics()["agent_supervisor_generation"]
        first.close()
        second = self.shadow()
        self.tick(second)
        self.assertEqual(self.tick(second)["supervisor"], "healthy")
        self.assertGreater(self.metrics()["agent_supervisor_generation"], generation)

    def test_a_group_that_was_not_inherited_publishes_nothing(self):
        path = os.path.join(self.feed, "metrics.prom")
        observer = Observer("unused", os.path.join(self.state, "o"), lambda: 0,
                            lambda: "2030-01-01T00:00:00+00:00", lambda: None)
        sample = {
            "status": "unknown",
            "sweep_age": None,
            "observed_utc": "2030-01-01T00:00:00+00:00",
        }
        with self.assertRaises(OSError):
            observer.export(sample, path, gid=self.gid + 1)
        self.assertEqual(os.listdir(self.feed), [])

    def seed(self):
        """SYNTHETIC: a trusted host elsewhere left ready work and a lost return."""

        class Channel:
            sends = 0

            def supports(self, route):
                return True

            def send(self, route, message):
                self.sends += 1
                raise RuntimeError("lost reply")

        registrar, channel = object(), Channel()
        router = CommitmentRouter(
            os.path.join(self.state, "tasks.db"),
            lambda: self.now,
            supervised=True,
            verifier=lambda *args: True,
            bindings=StaticBindings({"ops": ("lead", self.digest)}),
            registrar=registrar,
            approve_summary=lambda *args: True,
        )
        self.addCleanup(router.close)
        os.chmod(os.path.join(self.state, "tasks.db"), 0o600)
        router.enroll_lead(TOKEN, "ops")
        worker = router.register("slacker", "ops", registrar=registrar)
        router.set_status(worker, "idle")
        deadline = self.now + 3600

        def opened(key):
            router.grant_root(
                key, "ops", "test:route", ["change"], deadline, registrar=registrar
            )
            task = router.open_commitment(
                TOKEN, role="ops", grant=key, payload="p", criteria="c",
                authority=["change"], dedupe_key=key, deadline=deadline,
            )
            router.authorize(TOKEN, task, router.show(task)["revision"], "ok")
            return task

        returning = opened("returning")
        router.close_commitment(
            TOKEN, returning, router.show(returning)["revision"], "proof", "done"
        )
        router.deliver_returns(channel, registrar=registrar)
        ready = opened("ready")
        router.assign(TOKEN, ready, router.show(ready)["revision"], "slacker")
        return returning, channel

    def test_no_dispatch_and_no_return_across_restart(self):
        task, channel = self.seed()
        before = self.rows()
        owed = [{"task_id": task, "status": "uncertain"}]
        for _ in range(2):
            shadow = self.shadow()
            for _ in range(2):
                self.assertEqual(self.tick(shadow)["returns"], owed)
            shadow.close()
        self.assertEqual(self.rows(), before)
        self.assertEqual(channel.sends, 1)


if __name__ == "__main__":
    unittest.main()
