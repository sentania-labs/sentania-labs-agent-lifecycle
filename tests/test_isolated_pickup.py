"""Opt-in real pickup proofs. See pickup_proof/README.md.

BrokerIsolationProof needs no codex. HarnessTurnProof does. Both are skipped
unless AGENT_LIFECYCLE_PICKUP_PROOF=1; once opted in, a missing prerequisite is a
FAILURE marked BLOCKED, never a skip.

Needs a private PID namespace. The root launcher needs only SETUID, SETGID, CHOWN
and KILL. It signals only the process groups it started. It cannot read or delete
what the other UIDs own, so it empties their directories through helpers.
"""

import json
import os
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.dirname(HERE)
OPTED_IN = os.environ.get("AGENT_LIFECYCLE_PICKUP_PROOF") == "1"
UIDS = "64101,64102,64103"  # broker, lead, worker
PATH = "/usr/local/bin:/usr/bin:/bin"

CAPABILITIES = {"CHOWN": 0, "KILL": 5, "SETGID": 6, "SETUID": 7}  # bit numbers
# argv: directory, script, its arguments. Runs the script as `python script` would.
ENTER = """
import os, runpy, sys
os.chdir(sys.argv[1])
sys.argv = sys.argv[2:]
sys.path[0] = os.path.dirname(sys.argv[0])
runpy.run_path(sys.argv[0], run_name="__main__")
"""
EMPTY = """
import os, shutil, sys
for entry in os.scandir(sys.argv[1]):
    if entry.is_dir(follow_symlinks=False):
        shutil.rmtree(entry.path)
    else:
        os.unlink(entry.path)
"""


def live_processes(uids):
    found = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                with open(f"/proc/{name}/stat", "rb") as handle:
                    state = handle.read().rsplit(b")", 1)[1].split()[0]
                if state not in (b"Z", b"X") and os.stat(f"/proc/{name}").st_uid in uids:
                    found.append(int(name))
            except OSError:
                pass
    return found


def describe(pid):
    """Enough to tell what a stray was."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            head, tail = handle.read().rsplit(b")", 1)
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            argv = handle.read().replace(b"\0", b" ")[:200]
    except OSError:
        return f"pid {pid}: gone before it could be read"
    state, parent, group = tail.split()[:3]
    return (
        f"pid {pid} ({head.split(b'(', 1)[1].decode(errors='replace')}) "
        f"state={state.decode()} ppid={int(parent)} pgrp={int(group)} "
        f"argv={argv.decode(errors='replace')!r}"
    )


def routes():
    """Any route off this host. An empty network namespace has none."""
    found = []
    with open("/proc/net/route") as handle:
        found += [line.split()[0] for line in handle.readlines()[1:]]
    if os.path.exists("/proc/net/ipv6_route"):
        with open("/proc/net/ipv6_route") as handle:
            found += [line.split()[-1] for line in handle if line.split()[-1] != "lo"]
    return found


def as_uid(uid, code, *args):
    subprocess.run(
        [sys.executable, "-B", "-c", code, *args],
        user=uid, group=uid, extra_groups=[], cwd="/", env={"PATH": PATH},
        check=True, timeout=30,
    )


class Proof:
    """Shared by both proofs. Not a TestCase, so it is never run on its own."""

    def blocked(self, why):
        self.fail(f"BLOCKED: {why}")

    def prerequisites(self):
        if not sys.platform.startswith("linux") or os.geteuid() != 0:
            self.blocked("needs a Linux root launcher to separate three UIDs")
        try:
            with open("/proc/2/stat", "rb") as handle:
                if b"(kthreadd)" in handle.read():
                    self.blocked("this is the host PID namespace")
        except FileNotFoundError:
            pass
        with open("/proc/self/status") as handle:
            held = next(int(l.split()[1], 16) for l in handle if l.startswith("CapEff:"))
        missing = [name for name, bit in CAPABILITIES.items() if not held >> bit & 1]
        if missing:
            self.blocked(f"the launcher lacks capabilities: {missing}")
        try:
            uids = [int(u) for u in os.environ.get("PICKUP_PROOF_UIDS", UIDS).split(",")]
        except ValueError:
            self.blocked("PICKUP_PROOF_UIDS must be broker,lead,worker")
        if len(uids) != 3 or len(set(uids)) != 3 or min(uids) < 1000:
            self.blocked("need three different unprivileged UIDs")
        for uid in uids:
            try:
                pwd.getpwuid(uid)
            except KeyError:
                continue
            self.blocked(f"uid {uid} belongs to an account")
        if live_processes(set(uids)):
            self.blocked("a chosen uid already runs processes")
        if routes():
            self.blocked(f"network is not loopback only: {routes()}")
        routing = os.environ.get("PICKUP_PROOF_ROUTING", SOURCE)
        if not os.path.isfile(os.path.join(routing, "routing", "commitments.py")):
            self.blocked("set PICKUP_PROOF_ROUTING to the routing checkout")
        return uids, routing

    def codex(self):
        if os.path.exists("/etc/codex"):
            self.blocked("/etc/codex could inject system configuration")
        path = os.environ.get("PICKUP_PROOF_CODEX") or shutil.which("codex") or ""
        if not os.path.isabs(path) or not os.access(path, os.X_OK):
            self.blocked("no codex 0.180.0 on PATH or in PICKUP_PROOF_CODEX")
        return path

    def tree(self, uids, routing):
        root = tempfile.mkdtemp(prefix="pickup-proof-")
        self.addCleanup(self.remove, root, uids)
        os.chmod(root, 0o755)
        code = os.path.join(root, "code")
        ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
        for source, name in (
            (os.path.join(SOURCE, "agent_lifecycle"), "agent_lifecycle"),
            (os.path.join(routing, "routing"), "routing"),
            (os.path.join(HERE, "pickup_proof"), "pickup_proof"),
        ):
            shutil.copytree(source, os.path.join(code, name), ignore=ignore)
        for directory, _, files in os.walk(code):
            os.chmod(directory, 0o755)
            for name in files:
                os.chmod(os.path.join(directory, name), 0o644)
        broker, lead, worker = uids
        for name, uid, mode in (
            ("db", broker, 0o700),
            ("run", broker, 0o755),
            ("lead", lead, 0o700),
            ("worker", worker, 0o700),
        ):
            path = os.path.join(root, name)
            os.mkdir(path)
            os.chmod(path, mode)  # before chown: afterwards would need FOWNER
            os.chown(path, uid, uid)
        return root

    def remove(self, root, uids):
        broker, lead, worker = uids
        for name, uid in (("db", broker), ("run", broker), ("lead", lead), ("worker", worker)):
            path = os.path.join(root, name)
            if os.path.isdir(path):
                as_uid(uid, EMPTY, path)
                os.rmdir(path)
        shutil.rmtree(root)

    def stop(self, children, uids):
        """Wait for a clean exit; report whatever is left as strays.

        The control pipes are closed by now, so each client ends by itself, the
        launcher after closing its app-server. Only groups we started are killed.
        A stray outside them is left for the PID namespace's teardown.
        """
        end = time.monotonic() + 15
        while True:  # no reaping yet: an unreaped leader keeps its group ID ours
            left = live_processes(set(uids))
            if not left or time.monotonic() >= end:
                break
            time.sleep(0.05)
        strays = [describe(pid) for pid in left]
        groups = set()
        for pid in left:
            try:
                groups.add(os.getpgid(pid))
            except ProcessLookupError:
                pass
        for child in children:
            # A child still running, or a group that still has a survivor.
            if child.returncode is None or child.pid in groups:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        for child in children:
            child.wait(timeout=10)
        return strays

    def run_proof(self, mode):
        uids, routing = self.prerequisites()
        codex = None if mode == "isolation" else self.codex()
        root = self.tree(uids, routing)
        broker_uid, lead_uid, worker_uid = uids
        code = os.path.join(root, "code")
        script = lambda name: os.path.join(code, "pickup_proof", name)
        socket_path = os.path.join(root, "run", "broker.sock")
        children = []

        def spawn(uid, argv, cwd, fds, **options):
            # Popen changes directory BEFORE it changes user, and this root cannot
            # enter a 0700 directory of another UID. So the child moves itself.
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", ENTER, cwd, *argv],
                user=uid, group=uid, extra_groups=[], cwd="/", pass_fds=fds,
                env={"PYTHONPATH": code, "PATH": PATH},
                start_new_session=True, **options,
            )
            children.append(child)
            return child

        lead_pair, worker_pair = socket.socketpair(), socket.socketpair()
        log = open(os.path.join(root, "lead.log"), "w+b")  # root's own file
        try:
            lead_fd, worker_fd = lead_pair[1].fileno(), worker_pair[1].fileno()
            if mode == "isolation":
                lead_argv = [script("worker.py"), str(lead_fd), socket_path]
            else:
                lead_argv = [script("launcher.py"), str(lead_fd), socket_path,
                             os.path.join(root, "lead"), codex, mode]
            lead = spawn(
                lead_uid, lead_argv, os.path.join(root, "lead"), [lead_fd], stderr=log
            )
            worker = spawn(
                worker_uid,
                [script("worker.py"), str(worker_fd), socket_path],
                os.path.join(root, "worker"), [worker_fd],
            )
            ends = (lead_pair[0].fileno(), worker_pair[0].fileno())
            service = spawn(
                broker_uid,
                [script("service.py"), root, mode,
                 str(ends[0]), str(lead.pid), str(lead_uid),
                 str(ends[1]), str(worker.pid), str(worker_uid)],
                os.path.join(root, "db"), list(ends),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for sock in (*lead_pair, *worker_pair):
                sock.close()
            out, err = service.communicate(timeout=240)
            if service.returncode:
                log.seek(0)
                err += "\n--- lead log ---\n" + log.read().decode(errors="replace")[-4000:]
            self.assertEqual(service.returncode, 0, err)
        finally:
            for sock in (*lead_pair, *worker_pair):
                sock.close()
            log.close()
            strays = self.stop(children, uids)
        # A process that outlives a graceful shutdown breaks containment.
        self.assertEqual(strays, [], "processes survived a graceful shutdown")
        evidence = json.loads(out)
        print("\n" + json.dumps(evidence, indent=2))
        return evidence


@unittest.skipUnless(OPTED_IN, "opt-in: see tests/pickup_proof/README.md")
class BrokerIsolationProof(Proof, unittest.TestCase):
    def test_uid_and_process_separation_through_the_broker(self):
        self.assertEqual(self.run_proof("isolation")["picked_up_by"], "boss")


@unittest.skipUnless(OPTED_IN, "opt-in: see tests/pickup_proof/README.md")
class HarnessTurnProof(Proof, unittest.TestCase):
    def test_woken_lead_picks_up_through_the_broker(self):
        evidence = self.run_proof("tool")
        self.assertEqual((evidence["picked_up_by"], evidence["turn_starts"]), ("boss", 1))

    def test_model_text_alone_is_not_pickup(self):
        evidence = self.run_proof("text")
        self.assertEqual((evidence["picked_up_by"], evidence["turn_starts"]), (None, 1))


if __name__ == "__main__":
    unittest.main()
