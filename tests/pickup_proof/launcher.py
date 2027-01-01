"""The lead: the only holder of one private stdio app-server and its one thread.

This process is what the broker binds as "boss". Every byte the app-server gets
comes from its single command loop, which is what makes the guard in turn_start
atomic toward client input. That is a property of this launcher, NOT an
app-server precondition. `draft` and `prompt` are SYNTHETIC launcher flags.

A server request other than a dynamic tool call is never answered: the run fails.
"""

import collections
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time

from agent_lifecycle.process import Processes
from agent_lifecycle.wake import TEXT

from common import Channel, broker_call, client_handlers, run_commands
from model import Model

PINNED = "codex-cli 0.180.0"
TOOLS = [
    {
        "type": "function",
        "name": "read_inbox",
        "description": "Read the routed work waiting for you.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "type": "function",
        "name": "pickup_incident",
        "description": "Record that you have this incident.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "attempt_id": {"type": "integer"},
            },
            "required": ["incident_id", "attempt_id"],
            "additionalProperties": False,
        },
    },
]
CONFIG = """model = "proof-model"
model_provider = "proof"
approval_policy = "never"
sandbox_mode = "read-only"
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


class AppServer:
    def __init__(self, codex, env, cwd):
        self.process = subprocess.Popen(
            [codex, "app-server"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,  # stderr is inherited: the launcher's log
            env=env,
            cwd=cwd,
        )
        self.inbound = queue.Queue()
        self.requests = collections.deque()
        self.notifications = []
        self.sequence = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.process.stdout:
            self.inbound.put(line)
        self.inbound.put(None)

    def send(self, message):
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()

    def _take(self, timeout):
        line = self.inbound.get(timeout=timeout)
        if line is None:
            raise RuntimeError("app-server closed its output")
        return json.loads(line)

    def _file(self, message):
        if "method" not in message:
            raise RuntimeError("app-server sent an unmatched response")
        (self.requests if "id" in message else self.notifications).append(message)

    def close(self):
        """End of input first; kill only a server that will not leave."""
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def drain(self):
        while not self.inbound.empty():
            self._file(self._take(0))

    def wait(self, end):
        self._file(self._take(max(0.01, end - time.monotonic())))

    def request(self, method, params):
        self.sequence += 1
        wanted = self.sequence
        self.send({"id": wanted, "method": method, "params": params})
        end = time.monotonic() + 30
        while True:
            message = self._take(max(0.01, end - time.monotonic()))
            if "method" not in message and message.get("id") == wanted:
                if "error" in message:
                    raise RuntimeError(f"{method}: {message['error']}")
                return message["result"]
            self._file(message)


class Launcher:
    def __init__(self, channel, broker, home, codex, mode):
        self.channel, self.broker, self.home, self.codex = channel, broker, home, codex
        self.mode = mode
        procs = Processes()
        self.generation = {
            "boot": procs.boot_id(),
            "pid": os.getpid(),
            "start": procs.inspect(os.getpid()).start,
        }
        self.server = self.thread = self.turn = None
        self.draft = self.prompt = False
        self.turn_starts = 0

    def start(self):
        if self.server:
            raise RuntimeError("one app-server per launcher")
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": os.path.join(self.home, "home"),
            "CODEX_HOME": os.path.join(self.home, "codex"),
            "TMPDIR": os.path.join(self.home, "tmp"),
        }
        for path in (env["HOME"], env["CODEX_HOME"], env["TMPDIR"]):
            os.mkdir(path, 0o700)
        version = subprocess.run(
            [self.codex, "--version"], env=env, capture_output=True, text=True, timeout=30
        ).stdout.strip()
        if version != PINNED:
            raise RuntimeError(f"BLOCKED: need {PINNED}, found {version!r}")
        self.model = Model(self.mode, TEXT)
        with open(os.path.join(env["CODEX_HOME"], "config.toml"), "w") as handle:
            handle.write(CONFIG.format(url=self.model.url))
        self.server = AppServer(self.codex, env, self.home)
        self.server.request(
            "initialize",
            {
                "clientInfo": {"name": "pickup-proof", "version": "0"},
                "capabilities": {"experimentalApi": True},  # for dynamicTools
            },
        )
        self.server.send({"method": "initialized"})
        thread = self.server.request(
            "thread/start",
            {
                "ephemeral": True,
                "cwd": self.home,
                "approvalPolicy": "never",
                "sandbox": "read-only",
                "dynamicTools": TOOLS,
            },
        )["thread"]
        if thread.get("ephemeral") is not True:
            raise RuntimeError("the thread is not ephemeral")
        self.thread = thread["id"]
        return {"thread": self.thread, "version": version}

    def state(self):
        """The six fields a wake guard pins."""
        self.server.drain()
        status = self.server.request("thread/read", {"threadId": self.thread})
        status = status["thread"]["status"]["type"]
        loaded = self.server.request("thread/loaded/list", {})["data"]
        active = self.turn or (None if status == "idle" else f"unknown:{status}")
        return {
            "threadId": self.thread,
            "generation": self.generation,
            "exclusive": loaded == [self.thread] and self.server.process.poll() is None,
            "activeTurnId": active,
            "pendingPrompt": self.prompt or bool(self.server.requests),
            "draft": self.draft,
        }

    def hold(self, draft=False, prompt=False):
        self.draft, self.prompt = draft, prompt

    def turn_start(self, thread, text, guard):
        now = self.state()
        resting = (
            now["exclusive"] is True
            and now["activeTurnId"] is None
            and now["pendingPrompt"] is False
            and now["draft"] is False
        )
        if not resting or guard != now or thread != self.thread or text != TEXT:
            return {"refused": True}
        self.turn = self.server.request(
            "turn/start", {"threadId": thread, "input": [{"type": "text", "text": text}]}
        )["turn"]["id"]
        self.turn_starts += 1
        return {"refused": False, "turn": self.turn}

    def count(self):
        return {"turn_starts": self.turn_starts, "model_requests": self.model.requests}

    def finish_turn(self):
        """Serve the wake turn's tool calls until the app-server ends the turn."""
        turn, calls, end = self.turn, [], time.monotonic() + 60
        while True:
            if self.server.requests:
                calls.append(self._tool(self.server.requests.popleft(), turn, calls))
                continue
            done = [
                n["params"]["turn"]
                for n in self.server.notifications
                if n["method"] == "turn/completed" and n["params"]["turn"]["id"] == turn
            ]
            if done:
                break
            self.server.wait(end)
        self.turn = None
        return {
            "turn": turn,
            "status": done[0]["status"],
            "calls": calls,
            "model_errors": self.model.errors,
        }

    def _tool(self, request, turn, earlier):
        if request["method"] != "item/tool/call":
            raise RuntimeError(f"unanswered server request {request['method']}")
        params = request["params"]
        if (
            params["threadId"] != self.thread
            or params["turnId"] != turn
            or params.get("namespace") is not None
            or params["callId"] in [call["callId"] for call in earlier]
        ):
            raise RuntimeError("uncorrelated tool call")
        name, arguments = params["tool"], params["arguments"]
        if name == "read_inbox" and arguments == {}:
            # MISSING PRIMITIVE: the broker has no inbox operation, so the host
            # reads the router inbox for the lead.
            self.channel.send({"ask": "inbox"})
            found = self.channel.receive(30)["answer"]
            seen = broker_call(self.broker, "inspect", {"task_id": found["task_id"]})
            ok = seen["ok"]
            answer = {**found, "attempt_id": seen["result"]["attempt_id"]} if ok else seen
        elif name == "pickup_incident" and set(arguments) == {"incident_id", "attempt_id"}:
            answer = broker_call(self.broker, "pickup", arguments)
            ok = answer["ok"]
        else:
            raise RuntimeError(f"unknown tool call {name}")
        self.server.send(
            {
                "id": request["id"],
                "result": {
                    "success": ok,
                    "contentItems": [{"type": "inputText", "text": json.dumps(answer)}],
                },
            }
        )
        return {
            "tool": name,
            "callId": params["callId"],
            "threadId": params["threadId"],
            "turnId": params["turnId"],
            "ok": ok,
        }


def main():
    control, broker, home, codex, mode = sys.argv[1:]
    channel = Channel(socket.socket(fileno=int(control)))
    lead = Launcher(channel, broker, home, codex, mode)
    names = ("start", "state", "hold", "turn_start", "count", "finish_turn")
    handlers = {name: getattr(lead, name) for name in names}
    try:
        run_commands(channel, {**client_handlers(broker), **handlers})
    finally:
        if lead.server:
            lead.server.close()


if __name__ == "__main__":
    main()
