"""The trusted launcher: one process per role, and the only channel into it.

The launcher spawns a role's app-server under that role's own uid and keeps the
other end of a socket pair as its stdio. The generation it binds is the kernel's
(boot, pid, start) for the child it spawned, never anything the child says.

Because the launcher is the server's sole client, every turn, held prompt and
draft passes through it under the role's gate. It answers no approval or other
server request, steers no active turn and never starts a second process while a
recorded one lives. A terminal UI attached to the same server, or to its own,
holds drafts this cannot see: that transport is unsupported.

With `tools=True` (off by default) the one exception is a call to its own
`ready`, `inbox` and `pickup` tools. Every byte read must carry the spawned
child's kernel credentials. A call is only queued while reading, and run by
`poll`, never inside a send.

A role is launched with codex app-server shapes from version 0.180, exercised
by a scripted stand-in (tests/scripted_app_server.py).
"""

import json
import math
import os
import select
import socket
import struct
import subprocess
import threading
import time

from .service import Peer
from .supervision import Denied
from .tools import READY_TEXT, SPECS, CallLedger
from .wake import Refused

STATE = "launches.json"
LEDGER = "calls.db"
LINE_LIMIT = 4 * 1024 * 1024
QUEUE_LIMIT = 32
CREDENTIALS = struct.calcsize("3i")  # pid, uid, gid


class ChannelError(Exception):
    """The server may have acted on what was written."""


class Remote:
    """A process another supervisor started. It can be observed, never signalled."""

    def __init__(self, procs, process):
        self.procs = procs
        self.process = process
        self.pid = process["pid"]

    def poll(self):
        """None unless it is proven gone."""
        return 0 if self.procs.alive(self.process) is False else None

    def kill(self):
        pass  # closing its channel ends a stdio server's input

    def wait(self):
        pass


class AppServerChannel:
    """JSON lines over one socket. The caller holds the role's gate."""

    def __init__(
        self, sock, child, process, timeout, writer=None, binding=None, specs=SPECS
    ):
        """`writer` is the (pid, uid) every byte must come from; with it, tools."""
        sock.setblocking(False)
        self.specs = specs
        self.names = tuple(spec["name"] for spec in specs)
        self.writer = writer
        self.binding = binding  # () -> the live, in-lease registration or None
        self.granted = None  # (turn id, registration it was started under)
        self.calls = []  # (request id, params)
        self.seen = set()  # every server request id, when we reply to any
        self.origins = {}  # request id -> the thread that asked
        self.threads = set()  # every thread the server has announced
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
                chunk = self._receive()
            except (OSError, ValueError):
                chunk = b""
            self._buffer += chunk
            if not chunk or len(self._buffer) > LINE_LIMIT:
                self.broken = True
        return None

    def _receive(self):
        """b"" ends the channel: end of input, or a writer that is not the child."""
        if self.writer is None:
            return self.sock.recv(65536)
        # Room for credentials only: passed descriptors are truncated away.
        chunk, ancillary, flags, _ = self.sock.recvmsg(
            65536, socket.CMSG_SPACE(CREDENTIALS)
        )
        if not chunk:
            return b""
        senders = [
            struct.unpack("3i", data[:CREDENTIALS])[:2]
            for level, kind, data in ancillary
            if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS
        ]
        if flags & socket.MSG_CTRUNC or senders != [self.writer]:
            self._buffer = b""
            return b""
        return chunk

    def respond(self, number, answer):
        """The reply to one of our own tool calls. Nothing else is ever answered."""
        if self.broken:  # the id may not be ours alone
            return
        result = {
            "success": answer["ok"],
            "contentItems": [{"type": "inputText", "text": json.dumps(answer)}],
        }
        try:
            self._write({"id": number, "result": result})
        except (Refused, ChannelError):
            self.broken = True

    def pending(self, number):
        """Our tool call is still queued: not answered and not resolved."""
        return any(call[0] == number for call in self.calls)

    def finish_line(self):
        """Wait out a half-received message: it may withdraw a request."""
        deadline = time.monotonic() + self.timeout
        while self._buffer and not self.broken and time.monotonic() < deadline:
            message = self._read(max(0, deadline - time.monotonic()))
            if message is not None:
                self._handle(message)
        if self._buffer:
            self.broken = True

    def exclusive(self):
        return (
            not self.broken and self.alive() and self.threads <= {self.thread}
        )

    def _handle(self, message):
        method = message.get("method")
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        if method is None:
            return
        if "id" in message:
            if self.writer is not None:
                number = message["id"]
                if type(number) not in (int, str) or number in self.seen:
                    self.broken = True  # a reply could answer an approval
                    return
                self.seen.add(number)
            self.origins[message["id"]] = (
                params.get("threadId") or params.get("conversationId") or self.thread
            )
            if (
                self.writer is not None
                and method == "item/tool/call"
                and params.get("namespace") is None
                and params.get("tool") in self.names
            ):
                if len(self.calls) >= QUEUE_LIMIT:
                    self.broken = True
                else:
                    self.calls.append((message["id"], params))
                return
            self.prompts[message["id"]] = method  # it stays unanswered
            return
        if method == "serverRequest/resolved":
            number = params.get("requestId")
            # Only the thread that asked can withdraw it.
            if (
                type(number) in (int, str)
                and number in self.origins
                and params.get("threadId") == self.origins[number]
            ):
                self.prompts.pop(number, None)
                self.calls = [call for call in self.calls if call[0] != number]
            return
        if method == "thread/started":
            thread = params.get("thread")
            if isinstance(thread, dict) and isinstance(thread.get("id"), str):
                self.threads.add(thread["id"])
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
        client = {
            "clientInfo": {
                "name": "agent_lifecycle",
                "title": "agent-lifecycle launcher",
                "version": "0",
            }
        }
        thread_options = {"cwd": cwd, "approvalPolicy": approval, "sandbox": sandbox}
        if self.writer is not None:
            client["capabilities"] = {"experimentalApi": True}
            thread_options["dynamicTools"] = list(self.specs)
        hello = self.request("initialize", client)
        product = str(hello.get("userAgent", "")).split(" ")[0]
        if product.partition("/")[2] != version:
            raise Denied("unsupported-version")
        self._write({"method": "initialized"})
        started = self.request("thread/start", thread_options)
        thread = started.get("thread")
        if not isinstance(thread, dict) or not isinstance(thread.get("id"), str):
            raise Denied("unsupported-server")
        self.thread = thread["id"]

    def state(self):
        self.drain()
        return {
            "threadId": self.thread,
            "generation": dict(self.process),
            "exclusive": self.exclusive(),
            "activeTurnId": self.active,
            # Half a line may be a prompt: unknown, so nothing is sent.
            "pendingPrompt": None if self._buffer else bool(self.prompts),
            "draft": bool(self.draft),
        }

    def turn_start(self, text, guard):
        if self.state() != guard or guard["activeTurnId"] is not None:
            raise Refused
        granted = None
        if self.writer is not None:
            # Pinned before the send: the turn's tools belong to this one only.
            self.granted = None
            granted = self.binding()
            if granted is None:
                raise Refused
        result = self.request(
            "turn/start",
            {"threadId": self.thread, "input": [{"type": "text", "text": text}]},
        )
        turn = result.get("turn")
        if not isinstance(turn, dict) or not isinstance(turn.get("id"), str):
            self.broken = True
            raise ChannelError("no turn")
        if granted is not None:
            self.granted = (turn["id"], granted)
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

    def __init__(
        self,
        procs,
        version,
        spawn=subprocess.Popen,
        timeout=30,
        tools=False,
        specs=SPECS,
    ):
        self.tools = tools is True
        self.specs = specs
        self.service = None
        self.ledger = None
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

    def expose(self, service):
        """Give Host.serve()'s service to agents launched from now on, as tools."""
        if not self.tools:
            raise Denied("tools-disabled")
        self.ledger = CallLedger(self.host.databases.path(LEDGER))
        self.service = service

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
            if self.tools and self.service is None:
                raise Denied("no-service")
            with self._reserve:
                records = self._records()
                self._available(records, role, uid)
                # Durable before the spawn: a host that dies before it has the
                # process leaves an intent that only `release` clears.
                self._record(role, process=None, uid=uid, pending=True)
                # Unlike a pipe, a socket cannot be opened through /proc.
                ours, theirs = socket.socketpair()
                try:
                    if self.tools:  # before the child can write anything
                        ours.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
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
            return self._open_channel(
                role, uid, ours, child, process, records, ttl, cwd, approval, sandbox
            )

    def adopt(self, role, uid, sock, process, cwd, approval, sandbox):
        """Take the one connection of a role's own service. Nothing is spawned.

        The caller has authenticated `process` from the kernel. The socket is
        closed on any refusal. The binding lasts as long as the caller keeps the
        channel: it unbinds once the channel breaks or the process ends.
        """
        identity = self.host.identity
        with identity.guard(role):
            try:
                if uid in (0, os.getuid()):
                    raise Denied("shared-uid")
                if self.tools and self.service is None:
                    raise Denied("no-service")
                with self._reserve:
                    records = self._records()
                    self._available(records, role, uid)
                    self._record(role, process=process, uid=uid, pending=False)
            except BaseException:
                sock.close()
                raise
            child = Remote(self.procs, process)
            return self._open_channel(
                role,
                uid,
                sock,
                child,
                process,
                records,
                math.inf,
                cwd,
                approval,
                sandbox,
            )

    def _open_channel(
        self, role, uid, sock, child, process, records, ttl, cwd, approval, sandbox
    ):
        """The caller holds the role's gate and has recorded the process."""
        identity = self.host.identity
        try:
            writer = None
            if self.tools:
                writer = (child.pid, self.procs.credential_uid(child.pid, uid))
            channel = AppServerChannel(
                sock,
                child,
                process,
                self.timeout,
                writer,
                lambda: identity.registration(role),
                self.specs,
            )
            channel.uid = uid
            channel.draft = records.get(role, {}).get("draft", "")
            channel.open(self.pinned, cwd, approval, sandbox)
            identity.bind(role, uid, process, ttl)
            if self.host.waker is not None:
                self.host.waker.bind(role, channel.thread, identity.current(role))
        except BaseException:
            identity.unbind(role)
            self._discard(child, sock)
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

    def poll(self, later=None):
        """Read what the servers sent, then run their tool calls. Same thread as
        the broker: its databases belong to it. A call whose tool `later` names
        stays queued, and so do those behind it."""
        for role in list(self.channels):
            with self.host.identity.guard(role):
                channel = self.channels[role]
                channel.drain()
                for _ in range(len(channel.calls)):
                    channel.drain()  # it may resolve a call or raise a prompt
                    # Half a line may be a prompt: the call waits for the rest.
                    if channel.broken or channel._buffer or not channel.calls:
                        break
                    # Stays queued until answered, so a resolution can remove it.
                    number, params = channel.calls[0]
                    if later and later(params["tool"]):
                        break
                    answer = self._run(role, channel, number, params)
                    channel.drain()
                    channel.finish_line()
                    if channel.pending(number):
                        channel.respond(number, answer)
                        channel.calls.pop(0)

    def _stale(self, role, channel, registration):
        """Why `registration` no longer speaks for this channel, or None."""
        identity = self.host.identity
        if identity.current(role) != channel.process:
            return "identity-changed"
        if registration is None or identity.registration(role) != registration:
            return "registration-changed"
        return None

    def _unfit(self, role, channel, number, thread, turn):
        """Why this request may not run a tool right now, or None."""
        channel.drain()
        if not channel.pending(number):
            return "resolved"
        if thread != channel.thread or not channel.exclusive():
            return "foreign-thread"
        # Only a turn the host started has a registration to speak under.
        granted = channel.granted
        if granted is None or turn != granted[0] or turn != channel.active:
            return "stale-turn"
        if channel.draft or channel.prompts or channel._buffer:
            return "held"
        return self._stale(role, channel, granted[1])

    def _run(self, role, channel, number, params):
        """One tool call, under the role's gate."""

        def refused(reason):
            return {"ok": False, "reason": reason}

        tool, args = params["tool"], params.get("arguments")
        thread, turn = params.get("threadId"), params.get("turnId")
        call = params.get("callId")
        why = self._unfit(role, channel, number, thread, turn)
        if why:
            return refused(why)
        if not isinstance(call, str) or not 0 < len(call) <= 200:
            return refused("bad-call")
        if not isinstance(args, dict):
            return refused("bad-request")
        # A service may be holding work back: then the call is denied unrecorded.
        held = getattr(self.service, "held", None)
        why = held and held(tool)
        if why:
            return refused(why)
        incident = attempt = None
        if tool == "pickup":
            incident, attempt = args.get("incident_id"), args.get("attempt_id")
            if (
                not isinstance(incident, str)
                or not 0 < len(incident) <= 80
                or type(attempt) is not int
                or not 0 <= attempt < 2**63
            ):
                return refused("bad-request")
        # Some of the arguments are written down below: a service may refuse first.
        screen = getattr(self.service, "screen", None)
        if screen and not screen(tool, args, role):
            return refused("bad-request")
        why = self.ledger.claim(
            role, channel.process, thread, turn, call, tool, incident, attempt
        )
        if why:
            return refused(why)
        why = self._unfit(role, channel, number, thread, turn)  # the claim takes time
        if why:  # certainly never ran
            self.ledger.settle(role, channel.process, thread, call, "refused")
            return refused(why)
        # If this raises, the call stays `executing`: uncertain, never replayed.
        answer = self.service.handle(
            Peer(channel.process["pid"], channel.uid), {"op": tool, "args": args}
        )
        self.ledger.settle(
            role, channel.process, thread, call, "done" if answer["ok"] else "refused"
        )
        return answer

    def announce(self, role):
        """Ask the agent to call `ready`, once per process and registration.

        sent, duplicate, deferred, uncertain or unsupported.
        """
        return self._once(
            role,
            READY_TEXT,
            lambda process, binding: self.ledger.announced(role, process, binding),
            lambda process, binding, status: self.ledger.announce(
                role, process, binding, status
            ),
        )

    def ask(self, role, key, text):
        """One turn saying `text`, once per process and `key`. Answers as announce.

        `text` is the host's own wording. An uncertain send is never repeated.
        """
        return self._once(
            role,
            text,
            lambda process, binding: self.ledger.asked(role, process, key),
            lambda process, binding, status: self.ledger.ask(role, process, key, status),
        )

    def _once(self, role, text, read, write):
        identity = self.host.identity
        with identity.guard(role):
            channel = self.channels.get(role)
            if self.service is None or channel is None:
                return "unsupported"
            binding = identity.registration(role)
            if self._stale(role, channel, binding):
                return "unsupported"
            key = (channel.process, binding)
            before = read(*key)
            if before:
                return "duplicate" if before == "done" else "uncertain"
            state = channel.state()
            if state["exclusive"] is not True:
                return "unsupported"
            if (
                state["pendingPrompt"] is not False
                or state["draft"]
                or state["activeTurnId"] is not None
            ):
                return "deferred"
            write(*key, "executing")
            if self._stale(role, channel, binding):  # the claim takes time
                write(*key, None)
                return "unsupported"
            try:
                channel.turn_start(text, state)
            except Refused:
                write(*key, None)
                return "deferred"
            except Exception:
                return "uncertain"
            write(*key, "done")
            return "sent"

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
        if self.ledger is not None:
            self.ledger.close()
            self.ledger = self.service = None
