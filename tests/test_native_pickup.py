"""Opt-in: the real Launcher, broker and router, and codex app-server 0.180.0.

Run it like the other proofs, in the disposable container of pickup_proof/README.md:

    run_pickup_proof tests.test_native_pickup

The host is this root process, because spawning under a role's uid needs SETUID.
The lead and worker are the proof's second and third uids; the first is unused.
The model is a loopback script that only ever picks up what the inbox told it.
SYNTHETIC: the root grant, the lead's open/authorize/assign calls, the incident.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from agent_lifecycle.launcher import Launcher
from agent_lifecycle.process import Processes
from agent_lifecycle.service import Host, Peer, listen
from agent_lifecycle.supervision import Supervisor
from agent_lifecycle.wake import TEXT, CodexAppServerWake
from tests.pickup_proof.model import Model, _call, _say, _text
from tests.test_isolated_pickup import EMPTY, OPTED_IN, Proof, as_uid, live_processes

VERSION = "0.180.0"
INCIDENT = "proof-incident"
CONFIG = """model = "proof-model"
model_provider = "proof"
web_search = "disabled"
check_for_update_on_startup = false

[analytics]
enabled = false

[model_providers.proof]
name = "proof"
base_url = "{url}"
wire_api = "responses"
requires_openai_auth = false
request_max_retries = 0
stream_max_retries = 0
"""
SETUP = """
import os, sys
home, config = sys.argv[1], sys.argv[2]
for name in ("home", "codex", "tmp"):
    os.mkdir(os.path.join(home, name), 0o700)
with open(os.path.join(home, "codex", "config.toml"), "w") as handle:
    handle.write(config)
"""
DENIED = """
import sys
try:
    open(sys.argv[1], "rb")
except PermissionError:
    sys.exit(0)
sys.exit(1)
"""
ASK = """
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(b'{"op": "inbox", "args": {}}\\n')
print(s.recv(4096).decode())
"""


class Scripted(Model):
    """Each step of `plan` is made into a tool call from what came before it."""

    def __init__(self):
        self.plan, self.history, self.outputs = [], [], {}
        self.listed, self.texts = None, []
        super().__init__("native", None)

    def next_item(self, body):
        offered = {tool.get("name") for tool in body.get("tools", ())}
        if not {"ready", "inbox", "pickup"} <= offered:
            raise ValueError(f"the dynamic tools were not offered: {offered}")
        self.texts.append(json.dumps(body["input"]))
        for item in body["input"]:
            if item.get("type") == "function_call_output":
                self.outputs[item["call_id"]] = _text(item["output"])
        if not self.plan:
            return _say("Done.")
        name, arguments = self.plan[0](self)
        self.plan.pop(0)
        call = f"call-{len(self.history) + 1}"
        self.history.append((name, call))
        return _call(call, name, arguments)

    def answers(self, tool):
        return [json.loads(self.outputs[c]) for name, c in self.history if name == tool]


def tool(name):
    return lambda model: (name, {})


def from_inbox(offset=0):
    def step(model):
        (model.listed,) = model.answers("inbox")[-1]["result"]["incidents"]
        return "pickup", {
            "incident_id": model.listed["incident_id"],
            "attempt_id": model.listed["attempt_id"] + offset,
        }

    return step


def again(model):
    """A replaying model: the arguments it read before, after they are spent."""
    return "pickup", {k: model.listed[k] for k in ("incident_id", "attempt_id")}


@unittest.skipUnless(OPTED_IN, "opt-in: see tests/pickup_proof/README.md")
class NativePickupProof(Proof, unittest.TestCase):
    def setUp(self):
        uids, routing = self.prerequisites()
        self.codex_path = self.codex()
        if routing not in sys.path:
            sys.path.append(routing)
        _, lead, worker = uids
        self.uids = {"boss": lead, "ann": worker}
        self.children, self.host, self.worker_token = [], None, None
        self.root = tempfile.mkdtemp(prefix="native-proof-")
        self.addCleanup(shutil.rmtree, self.root)
        os.chmod(self.root, 0o755)
        self.private = os.path.join(self.root, "db")
        os.mkdir(self.private)
        os.chmod(self.private, 0o700)
        self.homes, self.models = {}, {}
        for role, uid in self.uids.items():
            home = self.homes[role] = os.path.join(self.root, role)
            os.mkdir(home)
            os.chmod(home, 0o700)  # before chown: afterwards would need FOWNER
            os.chown(home, uid, uid)
            self.addCleanup(self.empty, home, uid)
            model = self.models[role] = Scripted()
            self.addCleanup(model.server.server_close)
            self.addCleanup(model.server.shutdown)
            as_uid(uid, SETUP, home, CONFIG.format(url=model.url))
        self.addCleanup(self.shut_down)  # runs first: nothing is left writing

    def empty(self, path, uid):
        as_uid(uid, EMPTY, path)
        os.rmdir(path)

    def spawn(self, argv, **options):
        child = subprocess.Popen(argv, **options)
        self.children.append(child)
        return child

    def start(self):
        from routing import StaticBindings

        self.launcher = Launcher(
            Processes(), VERSION, spawn=self.spawn, timeout=30, tools=True
        )
        self.waker = CodexAppServerWake(
            self.launcher,
            os.path.join(self.private, "wakes.db"),
            VERSION,
            enabled=True,
        )
        digest = hashlib.sha256(b"boss-token").hexdigest()
        self.host = Host(
            self.private,
            list(self.uids.values()),
            bindings=StaticBindings({"build": ("boss", digest)}),
            teams={"build": {"lead": "boss", "workers": ("ann",)}},
            verify=lambda *args: False,
            verifier=lambda *args: False,
            procs=Processes(),
            clock=time.time,
            waker=self.waker,
        )
        self.host.router.enroll_lead("boss-token", "build")
        self.host.tokens["boss"] = "boss-token"
        if self.worker_token is None:
            self.worker_token = self.host.router.register(
                "ann", "build", registrar=self.host.registrar
            )
        self.host.tokens["ann"] = self.worker_token
        self.service = self.host.serve()
        self.launcher.attach(self.host)
        self.launcher.expose(self.service)

    def shut_down(self):
        """Close every app-server's input, then require that all of them left."""
        if self.host is None:
            return
        self.launcher.close()
        strays = self.stop(self.children, list(self.uids.values()))
        self.children = []
        self.host.close()
        self.waker.close()
        self.host = None
        self.assertEqual(strays, [], "processes survived a graceful shutdown")

    def launch(self, role):
        home, uid = self.homes[role], self.uids[role]
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": os.path.join(home, "home"),
            "CODEX_HOME": os.path.join(home, "codex"),
            "TMPDIR": os.path.join(home, "tmp"),
        }
        self.launcher.launch(
            role, uid, uid, [self.codex_path, "app-server"], home, 600, env,
            approval="never", sandbox="read-only",
        )

    def drive(self, done, what):
        end = time.monotonic() + 60
        while time.monotonic() < end:
            self.launcher.poll()
            if all(c.active is None for c in self.launcher.channels.values()) and done():
                return
            time.sleep(0.05)
        self.fail(f"{what}: {[(r, m.errors, m.history) for r, m in self.models.items()]}")

    def ready(self, role):
        self.assertEqual(self.launcher.announce(role), "sent")
        model = self.models[role]
        self.drive(
            lambda: not model.plan and self.host.broker.still_ready(role),
            f"{role} never became ready",
        )

    def lead(self, op, **args):
        """SYNTHETIC: the operations that have no native tool yet."""
        pid = self.launcher.channels["boss"].process["pid"]
        peer = Peer(pid, self.uids["boss"])
        answer = self.service.handle(peer, {"op": op, "args": args})
        self.assertTrue(answer["ok"], f"{op}: {answer}")
        return answer["result"]

    def check_isolation(self):
        for name in ("tasks.db", "dispatch.db", "calls.db", "wakes.db", "launches.json"):
            path = os.path.join(self.private, name)
            self.assertTrue(os.path.isfile(path), name)
            for uid in self.uids.values():
                as_uid(uid, DENIED, path)
        path = os.path.join(self.root, "broker.sock")
        uid = self.uids["boss"]
        with listen(path, 0o666) as listener:
            listener.settimeout(10)
            client = subprocess.Popen(
                [sys.executable, "-I", "-c", ASK, path], stdout=subprocess.PIPE,
                user=uid, group=uid, extra_groups=[], cwd="/",
            )
            self.service.serve_once(listener)
            out, _ = client.communicate(timeout=10)
        os.unlink(path)
        self.assertEqual(json.loads(out)["reason"], "unverified-requester")

    def pickups(self):
        return self.launcher.ledger.db.execute(
            "SELECT attempt, status FROM calls WHERE tool='pickup' ORDER BY rowid"
        ).fetchall()

    def test_native_ready_inbox_and_one_pickup(self):
        boss, ann = self.models["boss"], self.models["ann"]
        self.start()
        for role in self.uids:
            self.launch(role)
            self.models[role].plan = [tool("ready")]
            self.ready(role)
        self.check_isolation()

        router = self.host.router
        deadline = time.time() + 3600
        router.grant_root(
            "proof", "build", "proof:route-1", ["change"], deadline,
            registrar=self.host.registrar,
        )
        task = self.lead(
            "open", role="build", grant="proof", payload="p", criteria="c",
            authority=["change"], dedupe_key="proof", deadline=deadline,
        )["task_id"]
        for op, extra in (("authorize", {"note": "ok"}), ("assign", {"assignee": "ann"})):
            self.lead(op, task_id=task, revision=router.show(task)["revision"], **extra)
        self.host.broker.pump()
        self.drive(
            lambda: any(TEXT in text for text in ann.texts),
            "the worker was not woken",
        )
        attempt = router.show(task)["attempt_id"]

        supervisor = Supervisor()
        supervisor.routed = self.host.incident_routing()
        supervisor.clock = time.time
        incident = {
            "id": INCIDENT,
            "delivery": "pending",
            "deadline": time.time() + 300,
            "overdue": False,
            "escalation": None,
            "worker_address": "synthetic",
            "worker_process": dict(self.launcher.channels["ann"].process),
        }
        supervisor._sync_routing(
            {"assignments": {"ann": "boss"}, "incidents": {"ann": incident}}
        )

        boss.plan = [tool("inbox"), from_inbox(1), from_inbox(), from_inbox()]
        self.host.broker.pump()
        self.drive(lambda: not boss.plan, "the lead made no pickup")
        self.assertTrue(any(TEXT in text for text in boss.texts))
        self.assertEqual(
            boss.listed,
            {
                "incident_id": INCIDENT,
                "task_id": task,
                "attempt_id": attempt,
                "pickable": True,
            },
        )
        self.assertEqual(
            [a.get("reason", "ok") for a in boss.answers("pickup")],
            ["refused", "ok", "already-picked-up"],
        )
        self.assertEqual(
            self.pickups(), [(attempt + 1, "refused"), (attempt, "done")]
        )
        self.assertEqual(self.host.incident_routing().picked_up(INCIDENT), "boss")

        self.shut_down()
        self.start()
        self.launch("boss")
        self.assertFalse(self.host.broker.still_ready("boss"))
        boss.plan = [tool("inbox"), again, tool("ready")]
        self.ready("boss")
        self.assertEqual(boss.answers("inbox")[-1]["result"], {"incidents": []})
        self.assertEqual(boss.answers("pickup")[-1]["reason"], "already-picked-up")
        self.assertEqual(
            self.pickups(), [(attempt + 1, "refused"), (attempt, "done")]
        )
        self.assertEqual([m.errors for m in self.models.values()], [[], []])
        self.shut_down()
        self.assertEqual(live_processes(set(self.uids.values())), [])


if __name__ == "__main__":
    unittest.main()
