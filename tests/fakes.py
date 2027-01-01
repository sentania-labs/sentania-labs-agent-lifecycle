"""In-memory Herdr Core and process table, with isolated temporary roles and state."""

import itertools
import os
import tempfile
import threading
import unittest
from collections import namedtuple

from agent_lifecycle import config
from agent_lifecycle.herdr import CoreError, CoreUnavailable, Terminal
from agent_lifecycle.manager import Manager, Policy
from agent_lifecycle.state import Store

Info = namedtuple("Info", "start uid argv")


class FakeProcs:
    """Stands in for /proc and pidfd signalling."""

    def __init__(self):
        self.table = {}
        self.boot = "boot-1"
        self.starts = itertools.count(1)
        self.signalled = []
        self.ignores_signal = False
        self.before_signal = None
        self.on_exit = None

    def spawn(self, pid, argv):
        self.table[pid] = Info(next(self.starts), os.getuid(), tuple(argv))

    def boot_id(self):
        return self.boot

    def inspect(self, pid):
        return self.table.get(pid)

    def alive(self, identity):
        info = self.table.get(identity["pid"])
        return bool(
            identity["boot"] == self.boot and info and info.start == identity["start"]
        )

    def terminate(self, identity):
        if self.before_signal:
            self.before_signal()
        if not self.alive(identity):
            return
        self.signalled.append(identity["pid"])
        if not self.ignores_signal:
            self.on_exit(identity["pid"])


class FakeCore:
    def __init__(self, procs):
        self.procs = procs
        self.live = {}
        self.finished = {}
        self.hidden = set()  # alive, but missing from the inventory
        self.down = False
        # None, "before" (lost, nothing made), "after" (lost, made) or "not-started"
        self.run_error = None
        self.before_signal = None
        self.runs = []
        self.kills = []
        self.pids = itertools.count(1001)
        self.addresses = itertools.count(1)
        self.guard = threading.Lock()
        procs.on_exit = self.exited

    def exited(self, pid):
        for address in [a for a, t in self.live.items() if t.pid == pid]:
            self.finish(address)

    def terminals(self):
        if self.down:
            raise CoreUnavailable("down")
        with self.guard:
            listed = [t for a, t in self.live.items() if a not in self.hidden]
            return listed + list(self.finished.values())

    def get(self, address):
        if self.down:
            raise CoreUnavailable("down")
        found = self.live.get(address)
        if self.before_signal:
            self.before_signal()
        return found

    def put(self, address=None, **fields):
        with self.guard:
            address = address or f"t{next(self.addresses)}"
            fields.setdefault("labels", {})
            fields.setdefault("state", "live")
            fields.setdefault("pid", next(self.pids))
            self.live[address] = Terminal(address=address, **fields)
            self.procs.spawn(fields["pid"], fields.get("argv", ()))
            return address

    def change(self, address, **fields):
        self.live[address] = Terminal(**{**self.live[address].__dict__, **fields})

    def run(self, name, cwd, labels, argv):
        if self.run_error == "before":
            raise CoreError("reply lost")
        if self.run_error == "not-started":
            from agent_lifecycle.herdr import NotStarted

            raise NotStarted("hc could not be executed")
        self.runs.append({"name": name, "cwd": cwd, "labels": labels, "argv": argv})
        address = self.put(labels=dict(labels), argv=tuple(argv), cwd=cwd)
        if self.run_error == "after":
            raise CoreError("reply lost")
        return address

    def kill(self, address):
        self.kills.append(address)
        terminal = self.live.pop(address, None)
        if terminal:
            self.procs.table.pop(terminal.pid, None)

    def finish(self, address):
        """The program ends and Core keeps a finished record of it."""
        terminal = self.live.pop(address)
        self.procs.table.pop(terminal.pid, None)
        self.finished[address] = Terminal(
            address=address, state="finished", labels=terminal.labels
        )

    def lose_everything(self):
        """Core and its terminals die, leaving no records."""
        for terminal in self.live.values():
            self.procs.table.pop(terminal.pid, None)
        self.live.clear()
        self.finished.clear()


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class Case(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = os.path.realpath(temporary.name)
        self.state_dir = os.path.join(self.root, "state")
        self.work = os.path.join(self.root, "work")
        os.mkdir(self.work)
        self.procs = FakeProcs()
        self.core = FakeCore(self.procs)
        self.clock = Clock()
        self.policy = Policy(
            max_failures=4, base_delay=10, max_delay=25, healthy_after=100, launch_grace=30
        )

    def entry(self, **changes):
        entry = {
            "harness": "claude",
            "cwd": self.work,
            "model": "model-a",
            "sandbox": "unsandboxed",
            "approval": "on-request",
            "space": "ops",
            "tab": "lead",
            "enabled": True,
            "resume": "resume",
        }
        entry.update(changes)
        return entry

    def roles(self, **entries):
        entries = entries or {"lead": self.entry()}
        return config.parse(
            {"version": 1, "roles": {k.replace("_", "-"): v for k, v in entries.items()}}
        )

    def four_roles(self):
        codex = dict(harness="codex", sandbox="workspace-write", resume="fresh")
        return self.roles(
            lead=self.entry(),
            lab_admin=self.entry(tab="lab-admin"),
            slacker=self.entry(tab="slacker", **codex),
            slack_responder=self.entry(tab="slack-responder", approval="never", **codex),
        )

    def manager(self, roles=None, **options):
        options.setdefault("policy", self.policy)
        options.setdefault("clock", self.clock)
        options.setdefault("jitter", lambda: 1.0)
        options.setdefault("procs", self.procs)
        return Manager(roles or self.roles(), Store(self.state_dir), self.core, **options)

    def started(self, roles=None):
        """Launch and verify."""
        manager = self.manager(roles)
        manager.reconcile()
        manager.reconcile()
        return manager

    def condition(self, result, role="lead"):
        return result["roles"][role]["condition"]

    def record(self, role="lead"):
        return Store(self.state_dir).load()["roles"][role]

    def only_terminal(self):
        self.assertEqual(len(self.core.live), 1)
        return next(iter(self.core.live.values()))
