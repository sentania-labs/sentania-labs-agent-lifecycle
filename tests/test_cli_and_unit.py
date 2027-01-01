"""The real hc client and CLI against a fake `hc` executable, and the unit file."""

import json
import os
import shutil
import signal
import subprocess
import sys
import textwrap

from agent_lifecycle.herdr import CoreUnavailable, HcCore, parse_terminal
from agent_lifecycle.process import Processes

from .fakes import Case

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FAKE_HC = """\
#!{python}
import fcntl, json, os, subprocess, sys
home = os.path.dirname(os.path.abspath(__file__))
lock = open(os.path.join(home, "lock"), "w")
fcntl.flock(lock, fcntl.LOCK_EX)
path = os.path.join(home, "terminals.json")
data = json.load(open(path)) if os.path.exists(path) else {{}}
verb, args = sys.argv[1], sys.argv[2:]

def running(pid):
    try:
        with open("/proc/%d/stat" % pid) as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] not in "ZX"
    except OSError:
        return False

if verb == "ls":
    listing = [{{"address": address}} for address in data]
    hidden = os.path.join(home, "hidden_finished")
    if os.path.exists(hidden):
        listing = {{"terminals": listing, "hidden_finished": int(open(hidden).read())}}
    print(json.dumps(listing))
elif verb == "get":
    if args[0] not in data:
        sys.exit(3)
    record = data[args[0]]
    if not running(record["foreground"]["pid"]):
        record = dict(record, state="finished", foreground=None, status=None)
    print(json.dumps(record))
elif verb == "run":
    split = args.index("--")
    options, argv = args[:split], args[split + 1:]
    labels = dict(
        options[i + 1].split("=", 1) for i, a in enumerate(options) if a == "--label"
    )
    address = "t%d" % (len(data) + 1)
    # A real, harmless process whose command line looks like a node-launched harness.
    real = [os.path.join(home, "node"), os.path.join(home, argv[0]), *argv[1:]]
    child = subprocess.Popen(
        real, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True,
    )
    data[address] = {{
        "address": address, "state": "live", "labels": labels,
        "foreground": {{"name": argv[0], "pid": child.pid, "argv": real,
                       "cwd": options[options.index("--cwd") + 1]}},
        "status": {{"app": argv[0], "state": "idle"}},
    }}
    json.dump(data, open(path, "w"))
    print(json.dumps({{"address": address}}))
else:
    sys.exit(64)
"""


class CliTest(Case):
    def setUp(self):
        super().setUp()
        self.hc = os.path.join(self.root, "hc")
        with open(self.hc, "w") as handle:
            handle.write(FAKE_HC.format(python=sys.executable))
        os.chmod(self.hc, 0o700)
        os.symlink(os.path.realpath(sys.executable), os.path.join(self.root, "node"))
        with open(os.path.join(self.root, "claude"), "w") as handle:
            handle.write("import time\ntime.sleep(120)\n")
        self.addCleanup(self.kill_children)
        self.config = os.path.join(self.root, "agents.yaml")
        with open(self.config, "w") as handle:
            json.dump({"version": 1, "roles": {"lead": self.entry()}}, handle)

    def kill_children(self):
        path = os.path.join(self.root, "terminals.json")
        if not os.path.exists(path):
            return
        with open(path) as handle:
            records = json.load(handle).values()
        procs = Processes()
        for record in records:
            pid, argv = record["foreground"]["pid"], record["foreground"]["argv"]
            info = procs.inspect(pid)
            if info and list(info.argv) == argv:
                os.kill(pid, signal.SIGKILL)

    def command(self, *args):
        return [
            sys.executable, "-B", "-m", "agent_lifecycle", *args,
            "--config", self.config, "--state-dir", self.state_dir, "--hc", self.hc,
        ]

    def cli(self, *args):
        done = subprocess.run(
            self.command(*args), cwd=REPO, capture_output=True, text=True, timeout=60
        )
        return done.returncode, json.loads(done.stdout or done.stderr)

    def test_operator_cycle(self):
        self.assertEqual(self.cli("validate"), (0, {"roles": ["lead"], "valid": True}))
        self.assertEqual(self.cli("reconcile")[1]["roles"]["lead"]["condition"], "launching")
        self.assertEqual(self.cli("reconcile")[1]["roles"]["lead"]["condition"], "running")
        # A real pidfd signal; death may be observed on this call or the next.
        self.assertIn(
            self.cli("stop", "lead")[1]["roles"]["lead"]["condition"],
            ("stopped", "stop-pending"),
        )
        for _ in range(20):
            if self.cli("reconcile")[1]["roles"]["lead"]["condition"] == "stopped":
                break
        self.assertEqual(self.cli("reconcile")[1]["roles"]["lead"]["condition"], "stopped")
        self.assertTrue(self.cli("status")[1]["roles"]["lead"]["manual_stop"])
        self.assertEqual(self.cli("start", "lead")[1]["roles"]["lead"]["condition"], "launching")
        self.assertEqual(self.cli("stop", "nobody")[0], 2)

    def test_reconciles_with_a_hidden_finished_count(self):
        for count in (0, 3):
            with self.subTest(count=count):
                with open(os.path.join(self.root, "hidden_finished"), "w") as handle:
                    handle.write(str(count))
                self.cli("reconcile")
                code, result = self.cli("reconcile")
                self.assertEqual((code, result["roles"]["lead"]["condition"]), (0, "running"))
                self.assertEqual(len(HcCore(self.hc).terminals()), 1)

    def test_concurrent_processes_launch_once(self):
        running = [
            subprocess.Popen(
                self.command("reconcile"), cwd=REPO,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            for _ in range(8)
        ]
        self.assertEqual([process.wait(timeout=60) for process in running], [0] * 8)
        self.assertEqual(len(HcCore(self.hc).terminals()), 1)

    def test_missing_core_is_reported(self):
        os.unlink(self.hc)
        code, result = self.cli("reconcile")
        self.assertEqual((code, result["roles"]["lead"]["condition"]), (3, "core-down"))

    def test_unexpected_hc_output_fails_closed(self):
        live = {"address": "t1", "state": "live"}
        for data in (
            {},
            {**live, "state": "odd"},
            {**live, "address": "-x"},
            {**live, "foreground": {"cwd": 5}},
            {**live, "status": {"app": {}}},
        ):
            with self.subTest(data=data), self.assertRaises(CoreUnavailable):
                parse_terminal(data)


class UnitTest(Case):
    path = os.path.join(REPO, "systemd", "agent-lifecycle.service")

    def test_unit_leaves_terminals_alone_and_adds_no_privilege_settings(self):
        with open(self.path) as handle:
            unit = handle.read()
        self.assertIn("KillMode=process", unit)
        self.assertNotIn("User=", unit)

    def test_unit_verifies_offline(self):
        analyze = shutil.which("systemd-analyze")
        if not analyze:
            self.skipTest("systemd-analyze is not available")
        with open(self.path) as handle:
            unit = handle.read()
        copy = os.path.join(self.root, "agent-lifecycle.service")
        with open(copy, "w") as handle:
            handle.write(unit.replace("%h", self.root))
        done = subprocess.run(
            [analyze, "--user", "--man=no", "verify", copy],
            env={**os.environ, "HOME": self.root},
            capture_output=True, text=True, timeout=60,
        )
        if done.returncode and "Failed to initialize" in done.stderr:
            self.skipTest("systemd-analyze cannot run here: " + done.stderr.strip())
        self.assertEqual(done.returncode, 0, textwrap.shorten(done.stderr, 600))
        self.assertNotIn("agent-lifecycle.service:", done.stderr)
