"""The trusted local service: kernel-reported callers, private databases.

A caller is the exact process the host bound, as the kernel reports it on a Unix
socket (SO_PEERCRED plus start time and boot id). Nothing a caller says or
inherits counts: not its environment (HC_TERMINAL_ID), its uid, its ancestry or
any field of a request. A conversation resumed through a shared app server is
therefore refused unless the host can bind a process that is its own.

The service refuses to run if an agent shares its uid, because that agent could
open the databases directly. One thread serves one request per connection.
"""

import contextlib
import fcntl
import json
import os
import socket
import stat
import struct
import threading

from .routing_broker import (
    DispatchStore,
    IncidentRouting,
    RoutingBroker,
    SupervisedRouter,
    dispatched_process,
)
from .supervision import Denied
from .wake import Gates, WakingTransport

LIMIT = 65536

# Operation -> (required, optional) arguments. There is no registration here.
OPERATIONS = {
    "inspect": (("task_id",), ()),
    "commitment": (("task_id",), ()),
    "authorize": (("task_id", "revision", "note"), ()),
    "assign": (("task_id", "revision", "assignee"), ()),
    "ready": ((), ()),
    "inbox": ((), ()),
    "report": (
        ("task_id", "attempt_id", "revision", "kind", "evidence"),
        ("report_key",),
    ),
    "open": (
        ("role", "payload", "criteria", "authority", "dedupe_key", "deadline"),
        ("grant", "parent", "parent_revision"),
    ),
    "depend": (("task_id", "revision", "name", "detail"), ()),
    "satisfy": (("task_id", "revision", "name", "evidence"), ()),
    "ask": (
        (
            "task_id",
            "revision",
            "ref",
            "question",
            "recommendation",
            "alternatives",
            "consequence",
            "continuing",
        ),
        (),
    ),
    "waive": (("task_id", "revision", "child", "reason"), ()),
    "close": (("task_id", "revision", "evidence"), ("summary",)),
    "pickup": (("incident_id", "attempt_id"), ()),
}

# JSON true equals 1, so these must be integers exactly.
INTEGERS = (
    "task_id",
    "revision",
    "attempt_id",
    "parent",
    "parent_revision",
    "child",
)


class Peer:
    """Made only by the server, from the kernel's answer."""

    __slots__ = ("pid", "uid")

    def __init__(self, pid, uid):
        self.pid = pid
        self.uid = uid


class ProcessBindings:
    """Which exact process is which agent. Only the host calls bind and unbind.

    Held in memory: after a restart the host must bind again from its own
    verified launch records, and until then every caller is refused.
    """

    def __init__(self, procs, clock):
        self.procs = procs
        self.clock = clock
        self._bound = {}
        self._bindings = 0  # numbers each bind, so a rebinding is never the old one
        self.gates = Gates()
        self._mutex = threading.Lock()

    def guard(self, name):
        """Held across a send to `name`, so its binding cannot change under it."""
        return self.gates(name)

    def bind(self, name, uid, process, ttl):
        if uid in (0, os.getuid()):  # it could open the databases itself
            raise Denied("shared-uid")
        process = {key: process[key] for key in ("boot", "pid", "start")}
        with self.guard(name), self._mutex:
            if self.procs.alive(process) is not True:
                raise Denied("not-running")
            if any(
                other != name and bound[1] == process
                for other, bound in self._bound.items()
            ):
                raise Denied("shared-process")
            self._bindings += 1
            self._bound[name] = (uid, process, self.clock() + ttl, self._bindings)

    def binding(self, name):
        """Which bind of this name is in force, or None."""
        bound = self._bound.get(name)
        return bound[3] if bound else None

    def registration(self, name):
        """The bind in force, only while its process lives and its lease runs."""
        bound = self._bound.get(name)
        if (
            not bound
            or self.clock() >= bound[2]
            or self.procs.alive(bound[1]) is not True
        ):
            return None
        return bound[3]

    def unbind(self, name):
        with self.guard(name), self._mutex:
            self._bound.pop(name, None)

    def authenticate(self, peer):
        if type(peer) is not Peer:
            return None
        try:
            info = self.procs.inspect(peer.pid)
            boot = self.procs.boot_id()
        except (OSError, ValueError, IndexError):
            return None
        if info is None or info.uid != peer.uid:
            return None
        process = {"boot": boot, "pid": peer.pid, "start": info.start}
        with self._mutex:
            entries = list(self._bound.items())
        for name, (uid, bound, expires, binding) in entries:
            if uid == peer.uid and bound == process:
                return {"name": name, **process, "expires": expires, "binding": binding}
        return None

    def current(self, name):
        bound = self._bound.get(name)
        if not bound or self.procs.alive(bound[1]) is not True:
            return None
        return dict(bound[1])


class PrivateDatabases:
    """A 0700 directory of this service's own, held by one service at a time."""

    def __init__(self, directory, agent_uids):
        uid = os.getuid()
        uids = set(agent_uids)
        if not uids or uid in uids or 0 in uids:
            raise Denied("shared-uid")
        try:
            info = os.lstat(directory)
        except OSError:
            raise Denied("unsafe-directory") from None
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != uid
            or info.st_mode & 0o077
        ):
            raise Denied("unsafe-directory")
        self.directory = directory
        self._lock = os.open(
            os.path.join(directory, "service.lock"),
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
            0o600,
        )
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self._lock)
            raise Denied("database-in-use") from None

    def path(self, name):
        return os.path.join(self.directory, name)

    def close(self):
        if self._lock is not None:
            os.close(self._lock)
            self._lock = None  # a second close must not hit a reused descriptor


class Service:
    def __init__(self, broker):
        self.broker = broker

    def handle(self, peer, request):
        try:
            if not isinstance(request, dict) or set(request) != {"op", "args"}:
                raise Denied("bad-request")
            operation, args = request["op"], request["args"]
            if not isinstance(operation, str) or operation not in OPERATIONS:
                raise Denied("unknown-operation")
            required, optional = OPERATIONS[operation]
            if not isinstance(args, dict) or not (
                set(required) <= set(args) <= set(required) | set(optional)
            ):
                raise Denied("bad-request")
            if any(key in args and type(args[key]) is not int for key in INTEGERS):
                raise Denied("bad-request")
            if "deadline" in args and type(args["deadline"]) not in (int, float):
                raise Denied("bad-request")
            result = getattr(self.broker, operation)(peer, **args)
        except Denied as denial:
            return {"ok": False, "reason": denial.reason}
        except Exception:  # nothing internal is passed to a caller
            return {"ok": False, "reason": "refused"}
        return {"ok": True, "result": result}

    def serve_connection(self, connection):
        connection.settimeout(5)
        size = struct.calcsize("3i")
        pid, uid, _ = struct.unpack(
            "3i",
            connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size),
        )
        data = b""
        while b"\n" not in data and len(data) <= LIMIT:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data += chunk
        try:
            if len(data) > LIMIT or not data.endswith(b"\n"):
                raise ValueError
            request = json.loads(data)
        except (ValueError, RecursionError):
            request = None
        answer = self.handle(Peer(pid, uid), request)
        connection.sendall(json.dumps(answer).encode() + b"\n")

    def serve_once(self, listener):
        connection, _ = listener.accept()
        with connection, contextlib.suppress(OSError):
            self.serve_connection(connection)


class Host:
    """The one way to assemble the service: private databases first.

    `verify` and `verifier` are the domain's evidence checks (see RoutingBroker).
    Enrolling leads, registering workers and binding processes stay with the
    host, through `router`, `registrar`, `tokens` and `identity`.
    """

    def __init__(
        self,
        directory,
        agent_uids,
        *,
        bindings,
        teams,
        verify,
        verifier,
        procs,
        clock,
        waker=None,
        approve_summary=None,
    ):
        from routing.commitments import CommitmentRouter
        from routing.store import LocalInbox

        self.databases = PrivateDatabases(directory, agent_uids)
        self.registrar = object()
        self.tokens = {}
        self.identity = ProcessBindings(procs, clock)
        routing = SupervisedRouter(
            self.databases.path("tasks.db"),
            clock,
            verifier=verifier,
            enabled=True,
            factory=CommitmentRouter,
            bindings=bindings,
            registrar=self.registrar,
            approve_summary=approve_summary,
        )
        self.router = routing.router
        self.broker = None  # until serve(): nothing may be woken
        self.waker = waker
        if waker is not None:  # asked again before every send, retries included
            waker.eligible = self._wake_eligible
            waker.gates = self.identity.gates
        self.dispatches = DispatchStore(self.databases.path("dispatch.db"))
        self.router.process_check = dispatched_process(self.identity, self.dispatches)
        for name in ("tasks.db", "dispatch.db"):
            os.chmod(self.databases.path(name), 0o600)
        transport = WakingTransport(
            LocalInbox(self.router),
            self.identity,
            self.router,
            self.registrar,
            waker,
        )
        # The broker copies the tokens, so it is made once they are all known.
        self._parts = (routing, transport, teams, verify, clock)

    def _wake_eligible(self, key, recipient):
        """False retires the wake; None keeps it deferred."""
        waiting = self.router.wake_eligible(key, recipient)
        if waiting is not True:
            return waiting
        # The waker asks after its state lookup and has just confirmed that this
        # is still the session it looked up.
        session = self.waker.sessions.get(recipient)
        if (
            self.broker is None
            or not session
            or not self.broker.wake_allowed(str(key), recipient, session[1])
        ):
            return None
        return True

    def serve(self):
        """After enrollment: the broker and service over the tokens so far."""
        routing, transport, teams, verify, clock = self._parts
        self.broker = RoutingBroker(
            routing,
            transport,
            self.identity,
            teams,
            self.tokens,
            verify,
            clock,
            self.dispatches,
        )
        return Service(self.broker)

    def incident_routing(self):
        """Give this to Manager(routed=...) in the same process."""
        return IncidentRouting(self.router, self.dispatches, self.registrar)

    def close(self):
        self.dispatches.close()
        self.router.close()
        self.databases.close()


def listen(path, mode=0o660):
    """A new socket. Put it in a directory agents can enter but not write."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listener.bind(path)  # fails if anything is already there
        os.chmod(path, mode)
        listener.listen(8)
    except OSError:
        listener.close()
        raise
    return listener
