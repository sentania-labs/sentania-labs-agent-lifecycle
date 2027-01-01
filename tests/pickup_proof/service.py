"""The broker role: real private databases, broker, router, wake ledger.

Modes: "isolation" (no harness, no wake), "tool" and "text" (harness turn).
SYNTHETIC here: the blocked-worker incident (no Manager, no Core), the root grant,
the lead token and binding, and the evidence checks. Exits nonzero on the first
thing that does not hold.
"""

import hashlib
import json
import os
import secrets
import select
import socket
import subprocess
import sys
import threading
import time

from agent_lifecycle.process import Processes
from agent_lifecycle.service import Host, listen
from agent_lifecycle.supervision import Supervisor
from agent_lifecycle.wake import TEXT, CodexAppServerWake, Refused
from routing import StaticBindings

from common import Channel

VERSION = "codex-cli 0.180.0"
INCIDENT = "proof-incident"
WANTED = f"incident_wake:{INCIDENT}"
# A new process that reads only the durable wake ledger.
REPLAY = """
import json, sys
from agent_lifecycle.wake import CodexAppServerWake
wake = CodexAppServerWake(None, sys.argv[1], "unused", enabled=True)
print(wake.wake(sys.argv[2], "boss", json.loads(sys.argv[3])))
"""


def check(condition, what):
    if not condition:
        raise AssertionError(what)


class Agent:
    def __init__(self, world, fd):
        self.world = world
        self.channel = Channel(socket.socket(fileno=fd))

    def call(self, _command, **args):
        """Send one command, serving the broker socket until it is answered."""
        self.channel.send({"cmd": _command, "args": args})
        end = time.monotonic() + 90
        while True:
            if not self.channel.has_line():
                ready = select.select(
                    [self.channel.sock, self.world.listener], [], [],
                    max(0, end - time.monotonic()),
                )[0]
                check(ready, f"timed out in {_command}")
                if self.world.listener in ready:
                    self.world.service.serve_once(self.world.listener)
                if self.channel.sock in ready:
                    self.channel.fill()
                continue
            message = self.channel.pop()
            check("error" not in message, f"{_command}: {message.get('error')}")
            return message["result"]

    def ok(self, op, **args):
        answer = self.call("op", op=op, args=args)
        check(answer["ok"], f"{op}: {answer}")
        return answer["result"]


class Client:
    """What CodexAppServerWake expects, answered by the exclusive launcher."""

    atomic_guard = True  # the LAUNCHER's guarantee, see launcher.py

    def __init__(self, lead, version):
        self.lead, self._version = lead, version
        # Held by the waker from its state read through dispatch, and by the one
        # path that changes draft or prompt. The launcher's single command loop
        # then orders that change wholly before or after the turn.
        self.lock = threading.RLock()

    def version(self):
        return self._version

    def hold(self, thread_id):
        return self.lock

    def set_held(self, draft=False, prompt=False):
        with self.lock:
            self.lead.call("hold", draft=draft, prompt=prompt)

    def thread_state(self, thread_id):
        return self.lead.call("state")

    def turn_start(self, thread_id, text, guard):
        if self.lead.call("turn_start", thread=thread_id, text=text, guard=guard)["refused"]:
            raise Refused

    def turn_steer(self, thread_id, expected_turn_id, text, guard):
        raise Refused  # only a resting lead is ever woken


class World:
    def __init__(self, databases, uids, agents, client, listener):
        self.databases, self.uids, self.client = databases, uids, client
        self.token = secrets.token_urlsafe(24)  # never printed or sent to an agent
        self.worker_token = None
        self.processes = agents
        self.listener = listener
        self.start()

    def start(self):
        procs = Processes()
        ledger = os.path.join(self.databases, "wakes.db")
        self.waker = None
        if self.client:
            self.waker = CodexAppServerWake(self.client, ledger, VERSION, enabled=True)
        self.host = Host(
            self.databases,
            self.uids,
            bindings=StaticBindings(
                {"build": ("boss", hashlib.sha256(self.token.encode()).hexdigest())}
            ),
            teams={"build": {"lead": "boss", "workers": ("ann",)}},
            verify=lambda *args: False,
            verifier=lambda context, evidence: False,
            procs=procs,
            clock=time.time,
            waker=self.waker,
        )
        if self.waker:
            os.chmod(ledger, 0o600)
        self.router = self.host.router
        self.router.enroll_lead(self.token, "build")
        self.host.tokens["boss"] = self.token
        if self.worker_token is None:
            self.worker_token = self.router.register(
                "ann", "build", registrar=self.host.registrar
            )
        self.host.tokens["ann"] = self.worker_token
        boot = procs.boot_id()
        for name, (pid, uid) in self.processes.items():
            info = procs.inspect(pid)
            check(info and info.uid == uid, f"{name} is not running under its uid")
            self.host.identity.bind(
                name, uid, {"boot": boot, "pid": pid, "start": info.start}, 600
            )
        self.service = self.host.serve()

    def stop(self):
        if self.waker:
            self.waker.close()
        self.host.close()

    def wake_status(self, task):
        """Whether the router delivered the incident wake to its lead."""
        return [
            e["status"]
            for e in self.router.show(task)["escalations"]
            if e["reason"] == WANTED
        ]

    def open_reasons(self, task):
        return [
            e["reason"]
            for e in self.router.show(task)["escalations"]
            if e["resolved_at"] is None
        ]

    def picked_up(self):
        return self.host.incident_routing().picked_up(INCIDENT)

    def supervise(self, incident):
        """One supervisor correlation pass over a synthetic blocked-worker incident."""
        supervisor = Supervisor()
        supervisor.routed = self.host.incident_routing()
        supervisor.clock = time.time
        supervisor._sync_routing(
            {"assignments": {"ann": "boss"}, "incidents": {"ann": incident}}
        )
        return incident["delivery"]


def route_work(world, lead, worker):
    """Real routed work by the bound processes, up to a correlated open incident."""

    def revision():
        return world.router.show(task)["revision"]

    deadline = time.time() + 3600
    world.router.grant_root(
        "proof", "build", "proof:route-1", ["change"], deadline,
        registrar=world.host.registrar,
    )
    task = lead.ok(
        "open", role="build", grant="proof", payload="proof work", criteria="proof",
        authority=["change"], dedupe_key="proof", deadline=deadline,
    )["task_id"]
    lead.ok("authorize", task_id=task, revision=revision(), note="proof")
    lead.ok("assign", task_id=task, revision=revision(), assignee="ann")
    worker.ok("ready")
    world.host.broker.pump()
    attempt = world.router.show(task)["attempt_id"]
    worker.ok(
        "report", task_id=task, attempt_id=attempt, revision=revision(),
        kind="ack", evidence="started", report_key="ack",
    )
    incident = {
        "id": INCIDENT,
        "delivery": "pending",
        "deadline": time.time() + 300,
        "overdue": False,
        "escalation": None,
        "worker_address": "synthetic",
        "worker_process": world.host.identity.current("ann"),
    }
    world.supervise(incident)
    check(world.open_reasons(task) == [WANTED], "expected only the incident wake")
    return task, attempt, incident, world.router.show(task)


def deny_direct_state(world, agents):
    """Neither client, nor a subprocess of one, may open the broker's files."""
    names = ["tasks.db", "dispatch.db"] + (["wakes.db"] if world.waker else [])
    seen = {}
    for name in names:
        path = os.path.join(world.databases, name)
        check(os.path.isfile(path), f"{name} does not exist, so a refusal proves nothing")
        for role, agent in agents.items():
            for how in ("peek", "child_peek"):
                result = agent.call(how, path=path)
                check(
                    result == {"read": "EACCES", "write": "EACCES"},
                    f"{role} {how} {name}: {result}",
                )
                seen[f"{role}:{how}:{name}"] = "EACCES"
    return seen


def refuse_others(world, lead, worker, task, attempt):
    """Wrong callers and attempts, while the incident is still open."""
    args = {"incident_id": INCIDENT, "attempt_id": attempt}
    refusals = {}
    for label, answer in (
        ("worker_inbox", worker.call("op", op="inbox", args={})),
        ("lead_subprocess_inbox", lead.call("child_probe", op="inbox", args={})),
        ("worker_ready_subprocess", worker.call("child_probe", op="ready", args={})),
        ("worker", worker.call("op", op="pickup", args=args)),
        ("lead_subprocess", lead.call("child_probe", op="pickup", args=args)),
        ("wrong_attempt", lead.call(
            "op", op="pickup", args={**args, "attempt_id": attempt + 1})),
    ):
        check(answer["ok"] is False, f"{label} was not refused: {answer}")
        refusals[label] = answer["reason"]
    check(WANTED in world.open_reasons(task), "a refused caller cleared the wake")
    check(world.picked_up() is None, "a refused caller was recorded")
    return refusals


def listed(task, attempt):
    """What the lead's native inbox holds while the incident is open."""
    return {
        "incidents": [
            {
                "incident_id": INCIDENT,
                "task_id": task,
                "attempt_id": attempt,
                "pickable": True,
            }
        ]
    }


def unchanged(world, task, before):
    after = world.router.show(task)
    for field in ("state", "revision", "attempt_id", "deadline"):
        check(after[field] == before[field], f"the wake or pickup changed {field}")


def isolation(world, lead, worker):
    task, attempt, incident, before = route_work(world, lead, worker)
    lead.ok("ready")
    world.host.broker.pump()
    check(world.wake_status(task) == ["delivered"], "the incident wake was not delivered")
    check(lead.ok("inbox") == listed(task, attempt), "not in the lead's inbox")
    denied = deny_direct_state(world, {"lead": lead, "worker": worker})
    world.stop()
    world.start()
    check(lead.ok("inbox") == listed(task, attempt), "inbox did not survive reopening")
    refusals = refuse_others(world, lead, worker, task, attempt)
    lead.ok("pickup", incident_id=INCIDENT, attempt_id=attempt)
    check(world.picked_up() == "boss", "no durable pickup")
    world.stop()
    world.start()
    check(world.picked_up() == "boss", "pickup did not survive reopening")
    check(lead.ok("inbox") == {"incidents": []}, "a picked-up incident came back")
    check(world.supervise(incident) == "acknowledged", "supervisor missed the pickup")
    check(WANTED not in world.open_reasons(task), "the wake is still open")
    unchanged(world, task, before)
    return {
        "mode": "isolation",
        "harness_turn": "not exercised",
        "direct_state": denied,
        "refusals": refusals,
        "picked_up_by": world.picked_up(),
    }


def turn_proof(world, lead, worker, thread, mode, code):
    task, attempt, incident, before = route_work(world, lead, worker)

    # Bind the resting thread to the exact lead process, then hold a draft.
    generation = world.host.identity.current("boss")
    world.waker.bind("boss", thread, generation)
    resting = lead.call("state")
    check(resting["activeTurnId"] is None and resting["exclusive"], "lead is not resting")
    world.client.set_held(draft=True)
    lead.ok("ready")
    world.host.broker.pump()
    rows = world.waker.db.execute("SELECT key, status FROM wakes").fetchall()
    check(len(rows) == 1 and rows[0][1] == "pending", f"draft did not defer: {rows}")
    key = rows[0][0]
    refusals = {"draft": "deferred"}

    world.client.set_held(prompt=True)
    refusals["held_prompt"] = world.waker.recheck()[key]
    check(refusals["held_prompt"] == "deferred", "a held prompt did not defer")
    world.client.set_held()
    stale = {**generation, "start": generation["start"] + 1}
    refusals["stale_generation"] = world.waker.wake(key, "boss", stale)
    world.waker.bind("boss", "another-thread", generation)
    refusals["swapped_thread"] = world.waker.wake(key, "boss", generation)
    world.waker.bind("boss", thread, generation)
    check(
        (refusals["stale_generation"], refusals["swapped_thread"]) == ("stale", "stale"),
        f"stale or swapped was not refused: {refusals}",
    )
    # The state changes between the read and the dispatch: the launcher refuses.
    guard = lead.call("state")
    for changed in ({"draft": True}, {"prompt": True}):
        world.client.set_held(**changed)
        check(
            lead.call("turn_start", thread=thread, text=TEXT, guard=guard)["refused"],
            f"guard did not refuse {changed}",
        )
    world.client.set_held()
    for name, target, bad in (
        ("swap", "another-thread", guard),
        ("stale", thread, {**guard, "generation": stale}),
    ):
        check(
            lead.call("turn_start", thread=target, text=TEXT, guard=bad)["refused"],
            f"guard did not refuse {name}",
        )
    check(lead.call("count")["turn_starts"] == 0, "a refused wake started a turn")

    check(world.waker.recheck() == {key: "sent"}, "the resting lead was not woken")
    check(world.waker.wake(key, "boss", generation) == "duplicate", "not deduplicated")
    check(lead.call("count")["turn_starts"] == 1, "expected exactly one turn")
    check(world.picked_up() is None, "sent was treated as pickup")

    # Restart the broker state with the turn outstanding.
    world.stop()
    replay = subprocess.run(
        [sys.executable, "-B", "-c", REPLAY,
         os.path.join(world.databases, "wakes.db"), key, json.dumps(generation)],
        env={"PYTHONPATH": code},
        capture_output=True, text=True, timeout=30, check=True,
    ).stdout.strip()
    check(replay == "duplicate", f"new process did not deduplicate: {replay}")
    world.start()
    world.waker.bind("boss", thread, generation)
    check(world.waker.wake(key, "boss", generation) == "duplicate", "lost dedup")
    world.host.broker.pump()
    check(lead.call("count")["turn_starts"] == 1, "restart woke the lead again")

    denied = deny_direct_state(world, {"lead": lead, "worker": worker})
    refusals.update(refuse_others(world, lead, worker, task, attempt))

    result = lead.call("finish_turn")
    check(result["status"] == "completed", f"turn {result['status']}")
    check(not result["model_errors"], f"model fixture: {result['model_errors']}")
    picked = world.picked_up()
    delivery = world.supervise(incident)
    unchanged(world, task, before)
    if mode == "text":
        check(result["calls"] == [], "the text control made a tool call")
        check(picked is None and delivery == "pending", "model text counted as pickup")
        check(WANTED in world.open_reasons(task), "model text cleared the wake")
        check(lead.ok("inbox") == listed(task, attempt), "model text emptied the inbox")
    else:
        calls = result["calls"]
        check([c["tool"] for c in calls] == ["read_inbox", "pickup_incident"], f"{calls}")
        check(all(c["ok"] and c["turnId"] == result["turn"]
                  and c["threadId"] == thread for c in calls), f"uncorrelated: {calls}")
        check(picked == "boss" and delivery == "acknowledged", "no durable pickup")
        check(WANTED not in world.open_reasons(task), "the wake is still open")
        check(lead.ok("inbox") == {"incidents": []}, "a picked-up incident is listed")
    return {
        "mode": mode,
        "thread": thread,
        "turn": result["turn"],
        "calls": result["calls"],
        "wake_key": key,
        "direct_state": denied,
        "refusals": refusals,
        "replay_in_new_process": replay,
        "turn_starts": lead.call("count")["turn_starts"],
        "picked_up_by": picked,
    }


def main():
    root, mode = sys.argv[1], sys.argv[2]
    lead_fd, lead_pid, lead_uid, worker_fd, worker_pid, worker_uid = map(int, sys.argv[3:])
    agents = {"boss": (lead_pid, lead_uid), "ann": (worker_pid, worker_uid)}
    os.umask(0o077)
    listener = listen(os.path.join(root, "run", "broker.sock"), 0o666)
    lead, worker = Agent(None, lead_fd), Agent(None, worker_fd)
    # The lead's app-server starts before any broker state exists.
    early = type("Early", (), {"listener": listener})()
    lead.world = early
    started = None if mode == "isolation" else lead.call("start")
    client = Client(lead, started["version"]) if started else None
    world = World(os.path.join(root, "db"), [lead_uid, worker_uid], agents, client, listener)
    lead.world = worker.world = world
    try:
        if mode == "isolation":
            evidence = isolation(world, lead, worker)
        else:
            evidence = turn_proof(
                world, lead, worker, started["thread"], mode, os.path.join(root, "code")
            )
    finally:
        world.stop()
        listener.close()
    print(json.dumps(evidence))


if __name__ == "__main__":
    main()
