"""The trusted launcher: one process per role, and the only channel into it.

The launcher spawns a role's app-server under that role's own uid and keeps the
other end of a socket pair as its stdio. The generation it binds is the kernel's
(boot, pid, start) for the child it spawned, never anything the child says.

Because the launcher is the server's sole client, every turn, held prompt and
draft passes through it under the role's gate. It answers no server request,
steers no active turn and never starts a second process while a recorded one
lives. A terminal UI attached to the same server, or to its own, holds drafts
this cannot see: that transport is unsupported.

A role is launched with codex app-server shapes from version 0.180, exercised
only against a scripted stand-in (tests/scripted_app_server.py).
"""

import json
import os
import select
import socket
import subprocess
import threading
import time

from .supervision import Denied
from .wake import Refused

STATE = "launches.json"
LINE_LIMIT = 4 * 1024 * 1024


class ChannelError(Exception):
    """The server may have acted on what was written."""


class AppServerChannel:
    """JSON lines over the socket pair. The caller holds the role's gate."""

    def __init__(self, sock, child, process, timeout):
        sock.setblocking(False)
        self.sock = sock
        self.child = child
        self.process = process
        self.timeout = timeout
        self.thread = None
        self.active = None  # turn id
        self.prompts = {}  # request id -> method; held, never answered
        self.draft = ""
        self.broken = False
        self._finished = set()
        self._buffer = b""
        self._requests = 0

    def alive(self):
        return self.child.poll() is None

    def _write(self, message):
        """Refused only if not one byte left."""
        data = json.dumps(message).encode() + b"\n"
        sent = 0
        deadline = time.monotonic() + self.timeout
        while sent < len(data):
            try:
                if not select.select(
                    [], [self.sock], [], max(0, deadline - time.monotonic())
                )[1]:
                    raise TimeoutError
                sent += self.sock.send(data[sent:], socket.MSG_NOSIGNAL)
            except (OSError, ValueError) as error:
                self.broken = True
                if sent:
                    raise ChannelError("partly written") from error
                raise Refused from error

    def _read(self, wait):
        """The next message, or None if none arrived within `wait` seconds."""
        deadline = time.monotonic() + wait
        while not self.broken:
            line, newline, rest = self._buffer.partition(b"\n")
            if newline:
                self._buffer = rest
                try:
                    message = json.loads(line)
                    if not isinstance(message, dict):
                        raise ValueError
                except (ValueError, RecursionError):
                    self.broken = True
                    break
                return message
            try:
                remaining = max(0, deadline - time.monotonic())
                if not select.select([self.sock], [], [], remaining)[0]:
                    return None
                chunk = self.sock.recv(65536)
            except (OSError, ValueError):
                chunk = b""
            self._buffer += chunk
            if not chunk or len(self._buffer) > LINE_LIMIT:
                self.broken = True
        return None

    def _handle(self, message):
        method = message.get("method")
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        if method is None:
            return
        if "id" in message:  # a server request: it stays unanswered
            self.prompts[message["id"]] = method
            return
        if method == "serverRequest/resolved":
            self.prompts.pop(params.get("requestId"), None)
            return
        if method not in ("turn/started", "turn/completed"):
            return
        turn = params.get("turn")
        if params.get("threadId") != self.thread or not isinstance(turn, dict):
            return
        if method == "turn/completed":
            self._finished.add(turn.get("id"))
            if self.active == turn.get("id"):
                self.active = None
        elif turn.get("id") not in self._finished:
            self.active = turn.get("id")

    def drain(self):
        """Take in everything already sent to us, without waiting."""
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            message = self._read(0)
            if message is None:
                return
            self._handle(message)
        self.broken = True  # it never stops talking: its state is unknown

    def request(self, method, params):
        self._requests += 1
        number = self._requests
        self._write({"id": number, "method": method, "params": params})
        deadline = time.monotonic() + self.timeout
        while not self.broken and time.monotonic() < deadline:
            message = self._read(max(0, deadline - time.monotonic()))
            if message is None:
                continue
            if "method" not in message and message.get("id") == number:
                if not isinstance(message.get("result"), dict):
                    raise ChannelError("error reply")
                return message["result"]
            self._handle(message)
        self.broken = True  # a late reply would leave the state unknown
        raise ChannelError("no reply")

    def open(self, version, cwd, approval, sandbox):
        """One initialize, one thread. Anything unexpected refuses the launch."""
        hello = self.request(
            "initialize",
            {
                "clientInfo": {
                    "name": "agent_lifecycle",
                    "title": "agent-lifecycle launcher",
                    "version": "0",
                }
            },
        )
        product = str(hello.get("userAgent", "")).split(" ")[0]
        if product.partition("/")[2] != version:
            raise Denied("unsupported-version")
        self._write({"method": "initialized"})
        started = self.request(
            "thread/start",
            {"cwd": cwd, "approvalPolicy": approval, "sandbox": sandbox},
        )
        thread = started.get("thread")
        if not isinstance(thread, dict) or not isinstance(thread.get("id"), str):
            raise Denied("unsupported-server")
        self.thread = thread["id"]

    def state(self):
        self.drain()
        return {
            "threadId": self.thread,
            "generation": dict(self.process),
            "exclusive": not self.broken and self.alive(),
            "activeTurnId": self.active,
            # Half a line may be a prompt: unknown, so nothing is sent.
            "pendingPrompt": None if self._buffer else bool(self.prompts),
            "draft": bool(self.draft),
        }

    def turn_start(self, text, guard):
        if self.state() != guard or guard["activeTurnId"] is not None:
            raise Refused
        result = self.request(
            "turn/start",
            {"threadId": self.thread, "input": [{"type": "text", "text": text}]},
        )
        turn = result.get("turn")
        if not isinstance(turn, dict) or not isinstance(turn.get("id"), str):
            self.broken = True
            raise ChannelError("no turn")
        if turn["id"] not in self._finished:
            self.active = turn["id"]

    def close(self):
        self.sock.close()


class Launcher:
    """Host only. Also the wake client: it alone maps a thread to a channel.

    Build it first, give a CodexAppServerWake(launcher, ...) to Host, then
    attach(host). The host must call poll() regularly, or a talkative server
    blocks on a full socket.
    """

    atomic_guard = True

    def __init__(self, procs, version, spawn=subprocess.Popen, timeout=30):
        self.procs = procs
        self.pinned = version
        self.spawn = spawn
        self.timeout = timeout
        self.host = None
        self.channels = {}
        self._state = threading.Lock()
        # One across all roles: a uid is checked and taken in one step. The host's
        # database lock keeps a second host out.
        self._reserve = threading.Lock()

    def attach(self, host):
        self.host = host
        if host.waker is not None:
            host.waker.gates = host.identity.gates

    # Durable record: which process holds each role, and its unsent draft.

    def _records(self):
        try:
            with open(self.host.databases.path(STATE), encoding="utf-8") as handle:
                return json.load(handle)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            raise Denied("launch-records-unreadable") from None

    def _record(self, role, **changes):
        with self._state:
            records = self._records()
            records.setdefault(role, {"process": None, "uid": None, "draft": ""})
            records[role].update(changes)
            path = self.host.databases.path(STATE)
            with open(
                os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
                "w",
                encoding="utf-8",
            ) as handle:
                json.dump(records, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(path + ".new", path)

    def launch(
        self,
        role,
        uid,
        gid,
        argv,
        cwd,
        ttl,
        env,
        approval="on-request",
        sandbox="workspace-write",
    ):
        """Start and register a role's only process. Returns its thread id."""
        identity = self.host.identity
        with identity.guard(role):
            if uid in (0, os.getuid()):
                raise Denied("shared-uid")
            with self._reserve:
                records = self._records()
                self._available(records, role, uid)
                # Durable before the spawn: a host that dies before it has the
                # process leaves an intent that only `release` clears.
                self._record(role, process=None, uid=uid, pending=True)
                # Unlike a pipe, a socket cannot be opened through /proc.
                ours, theirs = socket.socketpair()
                try:
                    child = self.spawn(
                        argv,
                        stdin=theirs,
                        stdout=theirs,
                        stderr=subprocess.DEVNULL,
                        cwd="/",
                        env=env,
                        user=uid,
                        group=gid,
                        extra_groups=[],
                        start_new_session=True,
                        # Popen's own cwd is entered before the user changes, which
                        # fails for a role's private directory. This runs after.
                        preexec_fn=lambda: os.chdir(cwd),
                    )
                except Exception:  # Popen raised: there is no child
                    ours.close()
                    self._record(role, pending=False)
                    raise
                except BaseException:  # interrupted: there may be one
                    ours.close()
                    raise
                finally:
                    theirs.close()
                try:
                    info = self.procs.inspect(child.pid)
                    if info is None or info.uid != uid:
                        raise Denied("not-running")
                    process = {
                        "boot": self.procs.boot_id(),
                        "pid": child.pid,
                        "start": info.start,
                    }
                    self._record(role, process=process, pending=False)
                except BaseException:
                    self._discard(child, ours)
                    self._record(role, pending=False)
                    raise
            try:
                channel = AppServerChannel(ours, child, process, self.timeout)
                channel.draft = records.get(role, {}).get("draft", "")
                channel.open(self.pinned, cwd, approval, sandbox)
                identity.bind(role, uid, process, ttl)
                if self.host.waker is not None:
                    self.host.waker.bind(role, channel.thread, identity.current(role))
            except BaseException:
                identity.unbind(role)
                self._discard(child, ours)
                raise
            old = self.channels.pop(role, None)
            if old is not None:
                old.close()
            self.channels[role] = channel
            return channel.thread

    def _available(self, records, role, uid):
        for name, record in records.items():
            mine = name == role
            if record.get("pending"):  # a process may exist that we cannot name
                if mine or record["uid"] == uid:
                    raise Denied("launch-ambiguous")
                continue
            process = record["process"]
            if not process or self.procs.alive(process) is False:
                continue
            if mine:  # alive or unknown: never replace a session
                raise Denied("role-occupied")
            if record["uid"] == uid:
                raise Denied("shared-uid")

    @staticmethod
    def _discard(child, sock):
        """Our own child from a launch that failed; it has been given no work."""
        child.kill()
        child.wait()
        sock.close()

    def release(self, role, confirm_terminated=False):
        """Operator only: attest that an ambiguous launch left no process running."""
        with self.host.identity.guard(role), self._reserve:
            record = self._records().get(role)
            if confirm_terminated is not True or not record or not record.get("pending"):
                raise Denied("nothing-to-release")
            self._record(role, pending=False)

    def set_draft(self, role, text):
        """The operator's unsent text. While it is non-empty nothing is sent."""
        with self.host.identity.guard(role):
            self._record(role, draft=text)
            if role in self.channels:
                self.channels[role].draft = text

    def draft(self, role):
        with self.host.identity.guard(role):
            return self._records().get(role, {}).get("draft", "")

    def held_prompts(self, role):
        with self.host.identity.guard(role):
            channel = self.channels.get(role)
            if channel is None:
                return {}
            channel.drain()
            return dict(channel.prompts)

    def poll(self):
        for role in list(self.channels):
            with self.host.identity.guard(role):
                self.channels[role].drain()

    def recheck(self):
        """Hand unsent notifications to fresh sessions, then retry what never ran."""
        for role in list(self.channels):
            self.host.waker.handover(role)
        return self.host.waker.recheck()

    # The wake client

    def _find(self, thread):
        for role, channel in self.channels.items():
            if channel.thread == thread:
                return role, channel
        raise Refused

    def version(self):
        return self.pinned  # every open channel was checked against it

    def hold(self, thread):
        return self.host.identity.guard(self._find(thread)[0])

    def thread_state(self, thread):
        return self._find(thread)[1].state()

    def turn_start(self, thread, text, guard):
        self._find(thread)[1].turn_start(text, guard)

    def turn_steer(self, thread, turn, text, guard):
        raise Refused  # a prompt can arise mid-turn: wait for the turn to end

    def close(self):
        """Closing a channel ends a stdio server's input. Held prompts are not answered."""
        for channel in self.channels.values():
            channel.close()
        self.channels = {}
