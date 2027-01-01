"""Opt-in: the trusted launcher across real uids, with a scripted app-server.

Run it exactly like the other proofs, in the disposable container of
pickup_proof/README.md (private PID namespace, CHOWN KILL SETGID SETUID only):

    run_pickup_proof tests.test_three_uid

The host and launcher are this root process, because spawning under a role's uid
needs SETUID. The lead and worker are the proof's unused numeric uids. The
app-server is a stand-in and no model provider is involved.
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

from tests.test_isolated_pickup import EMPTY, OPTED_IN, Proof, as_uid, live_processes

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "scripted_app_server.py")
PROBE = """
import os, sys
try:
    os.listdir(sys.argv[1])
except PermissionError:
    sys.exit(0)
sys.exit(1)
"""


@unittest.skipUnless(OPTED_IN, "opt-in: see tests/pickup_proof/README.md")
class LauncherProof(Proof, unittest.TestCase):
    def setUp(self):
        uids, routing = self.prerequisites()
        if routing not in sys.path:
            sys.path.append(routing)
        from routing import StaticBindings

        from agent_lifecycle.launcher import Launcher
        from agent_lifecycle.process import Processes
        from agent_lifecycle.service import Host
        from agent_lifecycle.wake import CodexAppServerWake

        _, self.lead_uid, self.worker_uid = uids
        agents = (self.lead_uid, self.worker_uid)
        root = tempfile.mkdtemp(prefix="launcher-proof-")
        self.addCleanup(shutil.rmtree, root)
        os.chmod(root, 0o755)
        self.private = os.path.join(root, "db")
        os.mkdir(self.private)
        os.chmod(self.private, 0o700)
        self.script = shutil.copy(SERVER, os.path.join(root, "server.py"))
        os.chmod(self.script, 0o644)
        self.socket = os.path.join(root, "broker.sock")
        self.homes = {}
        for uid in agents:
            # Private to its role; this root has no DAC_OVERRIDE to enter it.
            path = self.homes[uid] = os.path.join(root, str(uid))
            os.mkdir(path)
            os.chmod(path, 0o700)  # before chown: afterwards would need FOWNER
            os.chown(path, uid, uid)
            self.addCleanup(self.empty, path, uid)

        self.launcher = Launcher(Processes(), "0.180.0", timeout=10)
        self.waker = CodexAppServerWake(
            self.launcher,
            os.path.join(self.private, "wakes.db"),
            "0.180.0",
            enabled=True,
        )
        self.addCleanup(self.waker.close)
        self.host = Host(
            self.private,
            list(agents),
            bindings=StaticBindings(
                {"build": ("boss", hashlib.sha256(b"boss-token").hexdigest())}
            ),
            teams={"build": {"lead": "boss", "workers": ("ann",)}},
            verify=lambda *args: False,
            verifier=lambda *args: False,
            procs=Processes(),
            clock=time.time,
            waker=self.waker,
        )
        self.addCleanup(self.host.close)
        self.addCleanup(self.stop)  # runs first: nothing is left writing
        self.launcher.attach(self.host)
        self.router = self.host.router
        self.router.enroll_lead("boss-token", "build")
        self.host.tokens["boss"] = "boss-token"
        self.host.tokens["ann"] = self.router.register(
            "ann", "build", registrar=self.host.registrar
        )

    def empty(self, path, uid):
        as_uid(uid, EMPTY, path)
        os.rmdir(path)

    def stop(self):
        for channel in self.launcher.channels.values():
            channel.child.kill()
            channel.child.wait()
        self.launcher.close()

    def launch(self, role, uid, mode):
        self.launcher.launch(
            role,
            uid,
            uid,
            [
                sys.executable, "-I", "-B", self.script, mode,
                "log",  # relative: in the role's own directory
                self.socket,
            ],
            self.homes[uid],
            600,
            {"PATH": os.defpath},
        )

    def entries(self, uid, kind):
        """Read as the role itself; the host cannot enter its directory."""
        read = subprocess.run(
            [sys.executable, "-I", "-c",
             "import sys; sys.stdout.write(open(sys.argv[1]).read())",
             os.path.join(self.homes[uid], "log")],
            user=uid, group=uid, extra_groups=[], cwd="/",
            capture_output=True, text=True, timeout=30, check=True,
        ).stdout
        complete = read[: read.rfind("\n") + 1]
        return [e[kind] for e in map(json.loads, complete.splitlines()) if kind in e]

    def say_ready(self, role, uid):
        before = len(self.entries(uid, "ready"))
        self.launcher.channels[role].child.send_signal(signal.SIGUSR1)
        self.service.serve_once(self.listener)
        deadline = time.monotonic() + 5
        while len(self.entries(uid, "ready")) == before and time.monotonic() < deadline:
            time.sleep(0.05)
        answers = self.entries(uid, "ready")
        self.assertEqual(len(answers), before + 1)
        self.assertTrue(answers[-1]["ok"], answers[-1])

    def dispatch(self, key):
        self.router.grant_root(
            key, "build", "slack:t", ["change"], time.time() + 900,
            registrar=self.host.registrar,
        )
        task = self.router.open_commitment(
            "boss-token", role="build", grant=key, payload="p", criteria="c",
            authority=["change"], dedupe_key=key, deadline=time.time() + 800,
        )
        self.router.authorize("boss-token", task, self.router.show(task)["revision"], "ok")
        self.router.assign("boss-token", task, self.router.show(task)["revision"], "ann")
        self.host.broker.pump()
        return task

    def test_three_uids(self):
        from agent_lifecycle.service import listen

        self.launch("boss", self.lead_uid, "done")
        self.launch("ann", self.worker_uid, "prompt")
        self.service = self.host.serve()
        self.listener = listen(self.socket, 0o666)
        self.listener.settimeout(10)
        self.addCleanup(self.listener.close)

        for uid in (self.lead_uid, self.worker_uid):  # no role reaches the databases
            as_uid(uid, PROBE, self.private)

        first = self.dispatch("one")
        self.assertEqual(self.router.show(first)["state"], "parked")  # not ready
        self.say_ready("ann", self.worker_uid)
        self.host.broker.pump()
        self.assertEqual(self.router.show(first)["state"], "delivered")
        deadline = time.monotonic() + 5
        while not self.launcher.held_prompts("ann") and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(self.launcher.held_prompts("ann"))

        self.launcher.set_draft("ann", "operator text")
        self.say_ready("ann", self.worker_uid)
        second = self.dispatch("two")
        self.assertEqual(self.router.show(second)["state"], "delivered")  # inbox
        self.assertEqual(list(self.launcher.recheck().values()), ["deferred"])
        received = self.entries(self.worker_uid, "received")
        self.assertEqual(sum(m.get("method") == "turn/start" for m in received), 1)
        self.assertFalse([m for m in received if "method" not in m])
        self.assertEqual(self.launcher.draft("ann"), "operator text")

        self.stop()
        left = live_processes({self.lead_uid, self.worker_uid})
        self.assertEqual(left, [])


if __name__ == "__main__":
    unittest.main()
