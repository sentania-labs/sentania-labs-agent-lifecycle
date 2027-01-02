"""Opt-in: the real runtime as an unprivileged broker, read under another uid.

Run it like the other proofs, in the disposable container of pickup_proof/README.md:

    run_pickup_proof tests.test_broker_feed

The test itself is root, to lay out ownership and to switch uids. The runtime is
never root except where it must refuse. It needs a root-owned directory nobody
else can write (PICKUP_PROOF_TRUSTED_DIR, default /proof, the container's tmpfs);
/tmp is refused.
"""

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from tests.test_isolated_pickup import (
    EMPTY,
    OPTED_IN,
    PATH,
    SOURCE,
    Proof,
    as_uid,
    live_processes,
)

READERS = 64200  # the gid of the fixture's agent-metrics
TOKEN = "disposable-lead-token"
ACCESS = """
import os, sys
feed, private = sys.argv[1], sys.argv[2]
def denied(call):
    try:
        call()
    except PermissionError:
        return True
    return False
if sys.argv[3] == "reader":
    info = os.stat(feed)  # root cannot look in here without DAC_OVERRIDE
    print(info.st_uid, info.st_gid, info.st_mode & 0o7777)
    print(open(feed).read())
    assert denied(lambda: open(feed, "a"))
    assert denied(lambda: open(feed + ".new", "w"))
    assert denied(lambda: os.unlink(feed))
else:
    assert denied(lambda: open(feed))
assert denied(lambda: open(private, "rb"))
"""


@unittest.skipUnless(OPTED_IN, "opt-in: see tests/pickup_proof/README.md")
class BrokerFeedProof(Proof, unittest.TestCase):
    def setUp(self):
        (self.broker, self.agent, self.reader), routing = self.prerequisites()
        parent = os.environ.get("PICKUP_PROOF_TRUSTED_DIR", "/proof")
        try:
            self.root = tempfile.mkdtemp(prefix="broker-proof-", dir=parent)
        except OSError:
            self.blocked(f"cannot create a directory in {parent}")
        self.addCleanup(shutil.rmtree, self.root)
        os.chmod(self.root, 0o755)
        self.code = os.path.join(self.root, "code")
        ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
        for source, name in ((SOURCE, "agent_lifecycle"), (routing, "routing")):
            shutil.copytree(
                os.path.join(source, name), os.path.join(self.code, name), ignore=ignore
            )
        for directory, _, files in os.walk(self.code):  # whatever the checkout's modes
            os.chmod(directory, 0o755)
            for name in files:
                os.chmod(os.path.join(directory, name), 0o644)
        # Modes before owners: afterwards root would need FOWNER.
        self.state = self.directory("state", 0o700, self.broker, self.broker)
        self.feed = self.directory("feed", 0o2750, self.broker, READERS)
        token = self.file("ops.token", TOKEN, 0o600)
        os.chown(token, self.broker, self.broker)
        digest = hashlib.sha256(TOKEN.encode()).hexdigest()
        bindings = self.file(
            "bindings.json",
            json.dumps({"roles": {"ops": {"lead": "lead", "token_sha256": digest}}}),
            0o644,
        )
        self.manifest = self.file(
            "runtime.json",
            json.dumps(
                {
                    "version": 1,
                    "broker_uid": self.broker,
                    "state_dir": self.state,
                    "export_dir": self.feed,
                    "export_gid": READERS,
                    "routing_bindings": bindings,
                    "teams": {
                        "ops": {
                            "lead": "lead",
                            "workers": ["slacker"],
                            "token_file": token,
                        }
                    },
                    "roles": {"slacker": {"uid": self.agent}},
                }
            ),
            0o644,
        )

    def directory(self, name, mode, uid, gid):
        path = os.path.join(self.root, name)
        os.mkdir(path)
        os.chmod(path, mode)
        os.chown(path, uid, gid)
        self.addCleanup(self.remove_owned, path, uid)
        return path

    def remove_owned(self, path, uid):
        as_uid(uid, EMPTY, path)
        os.rmdir(path)

    def file(self, name, text, mode):
        path = os.path.join(self.root, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(path, mode)
        return path

    def runtime(self, mode, **ids):
        return subprocess.Popen(
            [
                sys.executable, "-B", "-m", "agent_lifecycle.runtime", mode,
                "--manifest", self.manifest, "--interval", "1",
            ],
            cwd="/",
            env={"PATH": PATH, "PYTHONPATH": self.code},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **ids,
        )

    def as_broker(self):
        return {"user": self.broker, "group": self.broker, "extra_groups": []}

    def access(self, uid, groups, who):
        return subprocess.run(
            [
                sys.executable, "-I", "-c", ACCESS,
                os.path.join(self.feed, "metrics.prom"),
                os.path.join(self.state, "tasks.db"),
                who,
            ],
            user=uid, group=uid, extra_groups=groups, cwd="/",
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout

    def sweep(self, previous=-1):
        """One shadow run, read by the reader until its own progress is validated.

        Until then the feed still carries the `previous` instance's generation.
        """
        child = self.runtime("--shadow", **self.as_broker())
        try:
            end = time.monotonic() + 30
            metrics = {}
            while time.monotonic() < end and metrics.get("generation", -1) <= previous:
                time.sleep(0.5)
                self.assertIsNone(child.poll(), "the runtime left early")
                try:
                    owner, text = self.access(
                        self.reader, [READERS], "reader"
                    ).split("\n", 1)
                except subprocess.CalledProcessError:
                    continue  # not published yet
                metrics = {
                    k.removeprefix("agent_supervisor_"): float(v)
                    for k, v in (line.split() for line in text.splitlines() if line)
                }
            self.assertEqual(len(metrics), 7, metrics)
            self.assertGreater(metrics["generation"], previous)
            self.assertGreaterEqual(metrics["sequence"], 2)
            self.assertEqual(live_processes({self.broker, self.agent}), [child.pid])
            self.access(self.agent, [], "agent")
            self.assertEqual(owner, f"{self.broker} {READERS} {0o640}")
            child.send_signal(signal.SIGTERM)
            _, errors = child.communicate(timeout=20)
            self.assertEqual(child.returncode, 0, errors)
            return metrics
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()

    def test_root_is_refused_and_the_broker_publishes_across_restart(self):
        for mode in ("--check", "--shadow"):
            child = self.runtime(mode)
            _, errors = child.communicate(timeout=30)
            self.assertEqual(child.returncode, 2)
            self.assertEqual(json.loads(errors)["reason"], "root-refused")
        child = self.runtime("--check", **self.as_broker())
        _, errors = child.communicate(timeout=30)
        self.assertEqual(child.returncode, 0, errors)
        first = self.sweep()
        self.sweep(first["generation"])  # asserts that the generation rose


if __name__ == "__main__":
    unittest.main()
