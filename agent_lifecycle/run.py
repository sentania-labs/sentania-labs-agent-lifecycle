"""`runtime --run`: serve fixed role services from the unprivileged broker.

The broker starts, signals and replaces no process. Each role's systemd unit runs
under the role's uid and connects once (see role.py). That connection is the only
channel into its app-server; it is accepted only from the unit's main process and
only while the role has no live one.

The broker records nothing as a lead on its own authority. A root is opened when
the receiving lead's own process calls `record_root` in a turn started for it.

The broker attests nothing either. An agent asks for a review, the broker
publishes exactly what would be attested for the reviewer to read, and only the
separate issuer can write a record (see issuer.py).

No agent's words are kept or returned. A role passes identifiers, revisions, a
typed status and evidence references; the notes, the outcome and the return are
the broker's fixed values, and anything else is refused before it is written.

A worker whose process is gone, whose channel broke or who holds a prompt, while
it has a live attempt, is raised as an incident to its lead. A lead that is
unavailable or makes no progress on what it owes, a sending or uncertain
delivery included, is raised to its team's coordinator. The owner's request
text stays in the bridge's storage; the root holds only its digest. It is fetched
for the accountable lead or the current delivered assignee, checked against that
digest, returned to that caller and kept nowhere.

Every step of a sweep is isolated: a failed step is reported and withholds the
progress record, but does not close a channel, which would end its held prompts.
Closing the runtime does end every app-server it serves.

Once both sockets listen, the broker tells systemd READY=1. `check_ready` asks
the running broker, once, whether every configured role is ready now.
"""

import contextlib
import hashlib
import json
import os
import re
import secrets
import select
import socket
import stat
import time
import uuid
from dataclasses import dataclass

from .bridge_link import BridgeLink, NotQueued
from .evidence import (
    DIGEST,
    EVIDENCE,
    RECEIPT,
    Evidence,
    pilot_outcome,
    review_digest,
)
from .launcher import Launcher
from .observer import Observer
from .process import Processes
from .runtime import (
    OBSERVER,
    PROGRESS,
    Shadow,
    _id,
    _require,
    _token,
    _trusted,
    _unique,
    _unprivileged,
    check,
)
from .routing_broker import GENERATION
from .service import Host, Service, listen
from .state import Store
from .supervision import Denied
from .tools import SPECS, _spec
from .wake import CodexAppServerWake

FIELDS = {
    "version",
    "codex_version",
    "role_socket",
    "bridge_socket",
    "bridge_uid",
    "handoff_key_file",
    "policy",
    "roles",
    "review",
}
OPTIONAL = {"coordinators", "stall_after"}
STALL_AFTER = 600  # seconds without progress before a lead counts as stalled
STALL_RANGE = (60, 3600)
ROLE = {"cwd", "approval", "sandbox"}
REVIEW = {"uid", "gid", "dir", "socket", "ttl"}
REVIEW_TTL = (60, 3600)  # seconds an issued record lasts
REVIEWS = "reviews.json"  # private in the state directory, and published
BEAT = "reviews-progress.json"  # published beside it
BEAT_SECONDS = 1.0
INCIDENTS = "incidents.json"
MONITOR = "monitor.json"  # in the feed directory, for the external monitor
TEXT_LIMIT = 12000  # the bridge's, for an owner request
NOTE = "authorized"
REPORTED = {"ack": "acknowledged", "blocked": "blocked"}  # what the router keeps
DONE = "completed"  # the only status there is to review
ENDED = ("completed", "denied", "cancelled")
APPROVALS = ("on-request", "never")
SANDBOXES = ("read-only", "workspace-write")
CONFINED = ("slacker", "slack-responder")
SOCKET_DIR_MODE = 0o2750  # the role group connects; only the broker creates
UNIT = "/system.slice/agent-role@{}.service"
ROLE_SERVICE = "agent-role@{}.service"
BROKER_SERVICE = "agent-broker-run.service"
READY_SOCKET = "ready.sock"  # beside the role socket, for the broker's uid alone
READY_REQUEST_LIMIT = 256
READY_REPLY_LIMIT = 65536
READY_RETRY = 0.5  # seconds between asks while the broker says it is initializing
NONCE = re.compile(r"[0-9a-f]{64}\Z")
RELEASE = "release.json"  # root's, in System.release_dir; see gate_open
# Held until work is released, supervision included: it writes to the work it
# watches. Only the `ready` handshake, and of the role tools only `ready`, is not.
GATED_STEPS = (
    "recovery",
    "incidents",
    "leads",
    "review",
    "ask",
    "dispatch",
    "wake",
)
INVOCATION = re.compile(r"[0-9a-f]{32}\Z")
WORKERS = "workers.json"
WAKES = "wakes.db"
REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,74}\Z")  # it is put into a prompt
LABEL = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
VERSION = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z")
CRITERIA = "The receiving lead has verified that the owner's request is done."

_TEXT = {"type": "string"}
_NUMBER = {"type": "integer"}

RUN_SPECS = SPECS + (
    _spec("record_root", "As lead, record an offered owner request.", request_id=_TEXT),
    _spec("inspect", "Read a task's state and revision.", task_id=_NUMBER),
    _spec(
        "authorize",
        "As lead, authorize a task.",
        task_id=_NUMBER,
        revision=_NUMBER,
    ),
    _spec(
        "assign",
        "As lead, choose the worker.",
        task_id=_NUMBER,
        revision=_NUMBER,
        assignee=_TEXT,
    ),
    _spec("work", "List the assignments delivered to you."),
    _spec(
        "content",
        "Read the owner's request behind your task.",
        task_id=_NUMBER,
    ),
    _spec(
        "request_review",
        "Ask for independent review of finished work.",
        task_id=_NUMBER,
        status={"type": "string", "enum": [DONE]},
    ),
    _spec(
        "review",
        "Read your review. Once approved it gives the evidence and revision to use.",
        task_id=_NUMBER,
    ),
    _spec(
        "report",
        "As worker, report ack, blocked or complete. evidence is the reference from"
        " review for complete, and empty otherwise. After completing, call ready.",
        task_id=_NUMBER,
        attempt_id=_NUMBER,
        revision=_NUMBER,
        kind={"type": "string", "enum": ["ack", "blocked", "complete"]},
        evidence=_TEXT,
    ),
    _spec(
        "close",
        "As lead, close a task you verified. The owner gets a fixed receipt.",
        task_id=_NUMBER,
        revision=_NUMBER,
        evidence=_TEXT,
    ),
)


@dataclass(frozen=True)
class RunManifest:
    codex_version: str
    role_socket: str
    bridge_socket: str
    bridge_uid: int
    handoff_key_file: str
    policy: dict
    roles: dict
    review: dict
    coordinators: dict
    stall_after: int


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _replace(path, gid, value, reason):
    """Atomically publish `value` at 0640 to the one group that may read it."""
    temporary = f"{path}.{uuid.uuid4().hex}.tmp"
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            # Checked first: no other group may ever read it.
            _require(os.fstat(handle.fileno()).st_gid == gid, reason)
            os.fchmod(handle.fileno(), 0o640)
            json.dump(value, handle, sort_keys=True)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def _absolute(path):
    return (
        isinstance(path, str)
        and "\0" not in path
        and os.path.isabs(path)
        and os.path.normpath(path) == path
        and path != "/"
    )


def load(path, manifest, system):
    """Parse the run manifest against the base one. Trust is checked first."""
    _trusted(system, path, stat.S_ISREG, "untrusted-manifest")
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle, object_pairs_hook=_unique)
    except (OSError, ValueError, RecursionError):
        raise Denied("bad-manifest") from None
    _require(
        isinstance(data, dict)
        and FIELDS <= set(data) <= FIELDS | OPTIONAL
        and type(data["version"]) is int
        and data["version"] == 1,
        "bad-manifest",
    )
    _require(
        isinstance(data["codex_version"], str)
        and VERSION.match(data["codex_version"])
        and all(
            _absolute(data[key])
            for key in ("role_socket", "bridge_socket", "handoff_key_file")
        )
        and _id(data["bridge_uid"]),
        "bad-manifest",
    )
    _require(os.path.basename(data["role_socket"]) != READY_SOCKET, "bad-manifest")
    uids = {role["uid"] for role in manifest.roles.values()}
    _require(
        data["bridge_uid"] != manifest.broker_uid and data["bridge_uid"] not in uids,
        "shared-uid",
    )
    members = {
        name
        for team in manifest.teams.values()
        for name in (team["lead"], *team["workers"])
    }
    roles = data["roles"]
    # Every member is served, so every member needs a uid in the base manifest.
    _require(
        isinstance(roles, dict) and set(roles) == members == set(manifest.roles),
        "unserved-role",
    )
    for name, role in roles.items():
        _require(
            isinstance(role, dict)
            and set(role) == ROLE
            and _absolute(role["cwd"])
            and role["approval"] in APPROVALS
            and role["sandbox"] in SANDBOXES,
            "bad-role",
        )
        if name in CONFINED:
            _require(role["sandbox"] == "workspace-write", "bad-role")
        if name == "slack-responder":
            _require(role["approval"] == "never", "bad-role")
    policy = data["policy"]
    _require(isinstance(policy, dict) and set(policy) <= set(manifest.teams), "bad-policy")
    for authority in policy.values():
        _require(
            isinstance(authority, list)
            and authority
            and all(isinstance(a, str) and LABEL.match(a) for a in authority),
            "bad-policy",
        )
    review = data["review"]
    _require(
        isinstance(review, dict)
        and set(review) == REVIEW
        and _id(review["uid"])
        and _id(review["gid"])
        and _absolute(review["dir"])
        and _absolute(review["socket"])
        and type(review["ttl"]) is int
        and REVIEW_TTL[0] <= review["ttl"] <= REVIEW_TTL[1],
        "bad-review",
    )
    # Whoever attests is none of those whose work or word is attested.
    _require(
        review["uid"] not in uids | {manifest.broker_uid, data["bridge_uid"]},
        "shared-uid",
    )
    # A coordinator is the lead of another team, so never the role it watches.
    coordinators = data.get("coordinators", {})
    leads = {name: team["lead"] for name, team in manifest.teams.items()}
    _require(
        isinstance(coordinators, dict)
        and set(coordinators) <= set(leads)
        and all(
            name in leads.values() and name != leads[role]
            for role, name in coordinators.items()
        ),
        "bad-coordinator",
    )
    stall_after = data.get("stall_after", STALL_AFTER)
    _require(
        type(stall_after) is int and STALL_RANGE[0] <= stall_after <= STALL_RANGE[1],
        "bad-manifest",
    )
    return RunManifest(
        data["codex_version"],
        data["role_socket"],
        data["bridge_socket"],
        data["bridge_uid"],
        data["handoff_key_file"],
        policy,
        roles,
        review,
        coordinators,
        stall_after,
    )


def ready_path(config):
    return os.path.join(os.path.dirname(config.role_socket), READY_SOCKET)


def notify_ready():
    """sd_notify READY=1. Without NOTIFY_SOCKET nobody is waiting to be told."""
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return
    _require(address[0] in "/@", "bad-notify-socket")
    if address[0] == "@":
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(b"READY=1", address)


def _receive_line(connection, limit, deadline):
    """One newline-ended line within `limit` bytes, all of it before `deadline`."""
    data = b""
    while b"\n" not in data:
        remaining = deadline - time.monotonic()
        _require(remaining > 0, "timeout")
        connection.settimeout(remaining)
        try:
            chunk = connection.recv(4096)
        except socket.timeout:
            raise Denied("timeout") from None
        _require(chunk, "broker-unavailable")
        data += chunk
        _require(len(data) <= limit, "bad-ready-message")
    _require(data.index(b"\n") == len(data) - 1, "bad-ready-message")
    return data


def _object(data):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate key")
        return result

    try:
        value = json.loads(data, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise Denied("bad-ready-message") from None
    _require(isinstance(value, dict), "bad-ready-message")
    return value


def _service(system, name, deadline):
    """(MainPID, InvocationID) of an active unit, as systemd reports it."""
    remaining = deadline - time.monotonic()
    _require(remaining > 0, "timeout")
    state, pid, invocation = system.service(name, remaining)
    _require(state == "active" and pid > 1, "service-not-active")
    _require(INVOCATION.match(invocation), "service-not-active")
    return pid, invocation


def check_ready(manifest, path, system, procs=None):
    """Ask the running broker. It launches, writes and consumes nothing.

    Returns the ready role names. Only an authenticated "initializing" answer is
    asked again, with a new nonce, inside the one deadline. Anything else that is
    not ready, and anything stale, unknown or late, is refused at once.
    """
    broker = _unprivileged(system)
    _require(broker == manifest.broker_uid, "not-the-broker")
    config = load(path, manifest, system)
    procs = procs or Processes()
    _trusted(
        system,
        os.path.dirname(config.role_socket),
        stat.S_ISDIR,
        "unsafe-socket",
        owner=broker,
    )
    address = ready_path(config)
    try:
        info = system.lstat(address)
    except OSError:
        raise Denied("broker-unavailable") from None
    _require(
        stat.S_ISSOCK(info.st_mode)
        and info.st_uid == broker
        and stat.S_IMODE(info.st_mode) == 0o600,
        "unsafe-socket",
    )

    deadline = time.monotonic() + system.ready_timeout
    main, invocation = _service(system, BROKER_SERVICE, deadline)
    before = None  # the listener, once the kernel has said it is MainPID

    def unchanged():
        now = procs.inspect(main)
        _require(
            _service(system, BROKER_SERVICE, deadline) == (main, invocation)
            and now is not None
            and now.start == before.start,
            "broker-replaced",
        )

    while True:
        nonce = secrets.token_hex(32)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                connection.connect(address)
                pid, uid = system.peer(connection)
                # The kernel's word for who listens, not the reply's.
                _require(uid == broker and pid == main, "not-the-broker-service")
                if before is None:
                    before = procs.inspect(main)
                    _require(
                        before is not None and before.uid == broker, "broker-replaced"
                    )
                connection.sendall(json.dumps({"nonce": nonce}).encode() + b"\n")
                reply = _object(
                    _receive_line(connection, READY_REPLY_LIMIT, deadline)
                )
            except socket.timeout:
                raise Denied("timeout") from None
            except OSError:
                raise Denied("broker-unavailable") from None

        _require(reply.get("nonce") == nonce, "stale-reply")
        if reply.get("ok") is True:
            break
        _require(reply.get("ok") is False, "bad-ready-message")
        _require(set(reply) != {"ok", "nonce"}, "not-ready")
        _require(
            set(reply) == {"ok", "nonce", "invocation", "state"}
            and reply["state"] == "initializing",
            "bad-ready-message",
        )
        _require(reply["invocation"] == invocation, "stale-invocation")
        unchanged()
        _require(time.monotonic() + READY_RETRY < deadline, "initializing-timeout")
        time.sleep(READY_RETRY)

    _require(set(reply) == {"ok", "nonce", "invocation", "roles"}, "bad-ready-message")
    _require(reply["invocation"] == invocation, "stale-invocation")
    roles = reply["roles"]
    _require(
        isinstance(roles, dict) and set(roles) == set(manifest.roles), "role-inventory"
    )
    boot = procs.boot_id()
    pids, threads = {pid}, set()
    for name, role in roles.items():
        _require(
            isinstance(role, dict)
            and set(role) == set(GENERATION) | {"thread"}
            and type(role["pid"]) is int
            and type(role["start"]) is int
            and isinstance(role["thread"], str)
            and role["thread"],
            "bad-ready-message",
        )
        _require(
            role["pid"] not in pids and role["thread"] not in threads, "duplicate-role"
        )
        pids.add(role["pid"])
        threads.add(role["thread"])
        current = procs.inspect(role["pid"])
        _require(
            role["boot"] == boot
            and current is not None
            and current.start == role["start"]
            and current.uid == manifest.roles[name]["uid"],
            "stale-role",
        )
        unit_main, _ = _service(system, ROLE_SERVICE.format(name), deadline)
        _require(unit_main == role["pid"], "stale-role")

    unchanged()
    _require(time.monotonic() < deadline, "timeout")
    return sorted(roles)


def check_run(manifest, config, system):
    """Everything --run needs beyond check(). Returns the handoff key."""
    check(manifest, system)
    directory = os.path.dirname(config.role_socket)
    info = _trusted(
        system,
        directory,
        stat.S_ISDIR,
        "unsafe-socket",
        owner=manifest.broker_uid,
    )
    _require(
        stat.S_IMODE(info.st_mode) == SOCKET_DIR_MODE and info.st_gid != system.egid(),
        "unsafe-socket",
    )
    info = _trusted(
        system,
        config.review["dir"],
        stat.S_ISDIR,
        "unsafe-review",
        owner=manifest.broker_uid,
    )
    _require(
        stat.S_IMODE(info.st_mode) == SOCKET_DIR_MODE
        and info.st_gid == config.review["gid"]
        and info.st_gid != system.egid(),
        "unsafe-review",
    )
    key = _token(system, config.handoff_key_file, manifest.broker_uid).encode()
    _require(len(key) >= 32, "unsafe-token")
    try:
        system.handoff()
        system.commitments()
    except ImportError:
        raise Denied("commitments-unavailable") from None
    return key


class RunService(Service):
    """The broker's operations, and those that only a served role needs."""

    EXTRA = {
        "record_root": ("request_id",),
        "work": (),
        "content": ("task_id",),
        "request_review": ("task_id", "status"),
        "review": ("task_id",),
    }
    # The only broker operations a role may call, and the only arguments.
    TYPED = {
        "ready": (),
        "inbox": (),
        "inspect": ("task_id",),
        "authorize": ("task_id", "revision"),
        "assign": ("task_id", "revision", "assignee"),
        "pickup": ("incident_id", "attempt_id"),
        "report": ("task_id", "attempt_id", "revision", "kind", "evidence"),
        "close": ("task_id", "revision", "evidence"),
    }

    def __init__(self, broker, runner):
        super().__init__(broker)
        self.runner = runner

    def held(self, operation):
        """Why `operation` may not run now, or None. The launcher asks before it
        writes a call down. The ready handshake is never held."""
        if operation == "ready":
            return None
        if not self.runner.gate_open():
            return "work-not-released"
        if not self.runner.recovered:
            return "not-recovered"
        return None

    def handle(self, peer, request):
        operation = request.get("op") if isinstance(request, dict) else None
        reason = self.held(operation)
        if reason:
            return {"ok": False, "reason": reason}
        if not isinstance(operation, str) or operation not in self.EXTRA:
            try:
                request = self._typed(peer, request)
            except Denied as denial:
                return {"ok": False, "reason": denial.reason}
            except Exception:
                return {"ok": False, "reason": "refused"}
            return super().handle(peer, request)
        try:
            args = request.get("args")
            if not isinstance(args, dict) or set(args) != set(self.EXTRA[operation]):
                raise Denied("bad-request")
            result = getattr(self.runner, operation)(peer, **args)
        except Denied as denial:
            return {"ok": False, "reason": denial.reason}
        except Exception:  # nothing internal is passed to a caller
            return {"ok": False, "reason": "refused"}
        return {"ok": True, "result": result}

    def screen(self, tool, args, name=None):
        """Asked by the launcher before it writes an incident id down. `name` is
        the caller; without one no stalled-lead incident passes."""
        if tool != "pickup":
            return True
        incident, attempt = args.get("incident_id"), args.get("attempt_id")
        if incident in self.runner.incident_ids():
            return True
        return (
            type(attempt) is int
            and (incident, attempt) in self.runner.assigned_stalls(name)
        )

    def _typed(self, peer, request):
        """The broker's request, with every stored string fixed here or a reference."""
        _require(
            isinstance(request, dict) and set(request) == {"op", "args"}, "bad-request"
        )
        operation, args = request["op"], request["args"]
        _require(
            isinstance(operation, str) and operation in self.TYPED, "unknown-operation"
        )
        _require(
            isinstance(args, dict) and set(args) == set(self.TYPED[operation]),
            "bad-request",
        )
        if operation in ("report", "close"):
            evidence = args["evidence"]
            _require(isinstance(evidence, str), "bad-request")
        if operation == "authorize":
            args = {**args, "note": NOTE}
        elif operation == "pickup":
            name = None
            if args["incident_id"] not in self.runner.incident_ids():
                name = self.runner._caller(peer)
            _require(self.screen(operation, args, name), "bad-request")
        elif operation == "report":
            kind, attempt, revision = args["kind"], args["attempt_id"], args["revision"]
            _require(
                kind in ("ack", "blocked", "complete")
                and type(attempt) is int
                and type(revision) is int,
                "bad-request",
            )
            if kind == "complete":
                _require(EVIDENCE.match(evidence), "unverified-evidence")
            else:
                _require(evidence == "", "bad-request")
                evidence = REPORTED[kind]
            key = f"{kind}-{attempt}-{revision}"
            args = {**args, "evidence": evidence, "report_key": key}
        elif operation == "close":
            _require(EVIDENCE.match(evidence), "unverified-evidence")
            args = {**args, "summary": RECEIPT}
        return {"op": operation, "args": args}


class Runner(Shadow):
    def __init__(self, manifest, config, system, bridge=None, emit=None, **options):
        super().__init__(manifest, system, **options)
        self.config = config
        self.emit = emit or (lambda value: None)
        self.bridge = bridge or BridgeLink(config.bridge_socket, config.bridge_uid)
        self.uids = {role["uid"]: name for name, role in manifest.roles.items()}
        self.offers = {}  # request id -> (grant, handoff), rebuilt every recovery
        self.listener = self.launcher = self.waker = None
        self.ready_listener = None
        self.started = False  # every role has been ready at once
        self.proof = None  # role -> process, when work was last proven releasable
        self.was_ready, self.lost = set(), set()  # either ends "initializing"
        self.invocation = os.environ.get("INVOCATION_ID", "")  # set by systemd
        self.published = None  # what the reviewer's file holds, once written
        self.beats, self.beat_due, self.beat_every = 0, 0.0, BEAT_SECONDS
        self.raised = []  # workers with an open incident
        self.stalls = []  # open stalled-lead incidents, as the router holds them
        self.stall_after = config.stall_after
        # The latest sweep's recovery succeeded, and no work has been held since.
        self.recovered = False

    # Assembly

    def open(self):
        self.key = check_run(self.manifest, self.config, self.system)
        try:
            super().open()
        except BaseException:
            self.close()  # a refused start holds no database lock
            raise

    def _open(self, bindings):
        from routing import NotDelivered

        manifest, system = self.manifest, self.system
        self.store = Store(manifest.state_dir)
        self.launcher = Launcher(
            self.procs, self.config.codex_version, tools=True, specs=RUN_SPECS
        )
        self.waker = CodexAppServerWake(
            self.launcher,
            os.path.join(manifest.state_dir, WAKES),
            self.config.codex_version,
            enabled=True,
        )
        evidence = self.evidence = Evidence(system, manifest.state_dir, self.clock)
        self.host = Host(
            manifest.state_dir,
            [role["uid"] for role in manifest.roles.values()],
            bindings=bindings,
            teams={
                name: {"lead": team["lead"], "workers": tuple(team["workers"])}
                for name, team in manifest.teams.items()
            },
            verify=evidence.precheck,
            verifier=evidence.verify,
            procs=self.procs,
            clock=self.clock,
            waker=self.waker,
            approve_summary=lambda context, summary: summary == RECEIPT
            and evidence.approve(context, summary),
        )
        evidence.router = self.host.router
        self._enroll()
        self.host.serve()
        self.launcher.attach(self.host)
        self.launcher.expose(RunService(self.host.broker, self))
        self.commitments = system.commitments()(
            self.host.router,
            self.host.registrar,
            self.bridge,
            self.key,
            policy=self.config.policy,
            open_root=self._offer,
            not_delivered=NotDelivered,
            not_queued=NotQueued,
        )
        self.observer = Observer(
            os.path.join(manifest.state_dir, PROGRESS),
            os.path.join(manifest.state_dir, OBSERVER),
            self.monotonic,
            self._utc,
            self._probe,
        )
        self._listen()

    def _enroll(self):
        """Enroll only identities that do not exist yet. An existing one is never
        enrolled again: that would retire the identity its attempts were sent to.

        Every credential is checked, reading only, before any is written.
        """
        router = self.host.router
        with self.store.lock():
            stored = self.store.read_document(WORKERS)
            stored = {} if stored is None else stored
            _require(
                isinstance(stored, dict)
                and all(isinstance(t, str) and t for t in stored.values()),
                "identity-credential-mismatch",
            )
            stored = dict(stored)
            leads, workers = [], []
            for name, team in self.manifest.teams.items():
                lead = team["lead"]
                token = _token(
                    self.system, team["token_file"], self.manifest.broker_uid
                )
                self.host.tokens[lead] = token
                if not self._existing(lead, name, token):
                    leads.append((name, token))
                for worker in team["workers"]:
                    token = stored.get(worker)
                    if not self._existing(worker, name, token):
                        _require(
                            not router.bindings.is_lead_name(worker),
                            "identity-credential-mismatch",
                        )
                        stored[worker] = token = token or secrets.token_urlsafe(24)
                        workers.append((worker, name, token))
                    self.host.tokens[worker] = token
            held = list(self.host.tokens.values())
            _require(len(held) == len(set(held)), "identity-credential-mismatch")

            for name, token in leads:
                router.enroll_lead(token, name)
            if workers:
                # Saved first: a crash before enrollment is finished by the next
                # start with the same credential, so nothing is ever rotated.
                self.store.write_document(WORKERS, stored)
            for worker, name, token in workers:
                with router._tx():  # register() would choose a token we cannot save first
                    router._enroll(worker, name, token)

    def _existing(self, agent, role, token):
        """False if neither the agent nor the token is known. Refuses anything
        between that and an exact, current match."""
        router = self.host.router
        row = router._one("SELECT role, generation FROM agents WHERE name=?", agent)
        credential = token and router._one(
            "SELECT name, generation FROM credentials WHERE token_hash=?",
            hashlib.sha256(token.encode()).hexdigest(),
        )
        if row is None:
            _require(not credential, "identity-credential-mismatch")
            return False
        _require(
            credential
            and row["role"] == role
            and (credential["name"], credential["generation"])
            == (agent, row["generation"]),
            "identity-credential-mismatch",
        )
        return True

    def _listen(self):
        """Holding the database lock, so a socket left here is no live broker's."""
        path = self.config.role_socket
        self.listener = self._socket(path, 0o660)
        _require(
            os.lstat(path).st_gid == os.lstat(os.path.dirname(path)).st_gid,
            "unsafe-socket",
        )
        self.ready_listener = self._socket(ready_path(self.config), 0o600)

    @staticmethod
    def _socket(path, mode):
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            _require(
                stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(),
                "unsafe-socket",
            )
            os.unlink(path)
        listener = listen(path, mode)
        listener.setblocking(False)
        return listener

    # Readiness

    def _bound_role(self, name):
        """The role's current process and thread, if its channel and bindings agree."""
        channel = self.launcher.channels.get(name)
        process = self.host.identity.current(name)
        if not (
            channel
            and process
            and channel.process == process
            and channel.thread
            and channel.exclusive()  # unbroken, alive, no other thread
            and self.waker.sessions.get(name) == (channel.thread, process)
            and self.host.identity.registration(name) is not None
        ):
            return None
        return {**process, "thread": channel.thread}

    def _readiness(self):
        """Every configured role, ready now on its current process and thread."""
        roles = {}
        for name in self.manifest.roles:
            entry = self._bound_role(name)
            if entry and self.host.broker.still_ready(name):
                roles[name] = entry
                self.was_ready.add(name)
        _require(
            set(roles) == set(self.launcher.channels) == set(self.manifest.roles),
            "not-ready",
        )
        return roles

    def _initializing(self):
        """True only while a first start is still under way: each role has either
        not connected yet, or is soundly bound and has not yet said ready."""
        if self.started or self.lost:
            return False
        for name in self.manifest.roles:
            if name not in self.launcher.channels:
                if name in self.was_ready:
                    return False
            elif not self._bound_role(name):
                return False
            elif name in self.was_ready and not self.host.broker.still_ready(name):
                return False
        return True

    def _released(self):
        """Root's statement that this broker invocation, on this boot, may work.
        Read every time, so withdrawing it closes the gate."""
        path = os.path.join(self.system.release_dir, RELEASE)
        _trusted(self.system, path, stat.S_ISREG, "work-not-released")
        with open(path, "rb") as handle:
            record = _object(handle.read(4096))
        _require(
            set(record) == {"version", "boot", "invocation"}
            and type(record["version"]) is int
            and record["version"] == 1
            and INVOCATION.match(self.invocation)
            and record["invocation"] == self.invocation
            and record["boot"] == self.procs.boot_id(),
            "work-not-released",
        )

    def gate_open(self):
        """May production work be touched now? Closed unless known to be open.

        It opens only with root's release and every role ready at once. A role
        lost afterwards is an incident for supervision to handle. A replacement
        closes it until every role is ready again.
        """
        try:
            self._readiness()
            ready = self.started = True
        except Exception:  # not ready, or not known to be
            ready = False
        try:
            self._released()
        except Exception:  # missing, stale, wrong or unreadable
            self.proof = None
            self.recovered = False
            return False
        channels = self.launcher.channels
        if ready:
            self.proof = {name: dict(c.process) for name, c in channels.items()}
        opened = self.proof is not None and all(
            channel.process == self.proof[name] for name, channel in channels.items()
        )
        if not opened:
            self.recovered = False
        return opened

    def working(self):
        """The gate is open and recovery has succeeded since it last held work."""
        return self.gate_open() and self.recovered

    def _answer_ready(self):
        """One request from the broker's own uid. Nothing is written down."""
        try:
            connection, _ = self.ready_listener.accept()
        except OSError:
            return
        # A caller that gets no answer refuses, so a failure here is just closed.
        with connection, contextlib.suppress(Exception):
            deadline = time.monotonic() + 1
            if self.system.peer(connection)[1] != self.manifest.broker_uid:
                return
            request = _object(
                _receive_line(connection, READY_REQUEST_LIMIT, deadline)
            )
            nonce = request.get("nonce")
            _require(
                set(request) == {"nonce"}
                and isinstance(nonce, str)
                and NONCE.match(nonce),
                "bad-ready-message",
            )
            try:
                answer = {
                    "ok": True,
                    "nonce": nonce,
                    "invocation": self.invocation,
                    "roles": self._readiness(),
                }
            except Exception:  # its text is not repeated
                answer = {"ok": False, "nonce": nonce}
                if self._initializing():
                    answer.update(invocation=self.invocation, state="initializing")
            connection.settimeout(1)
            connection.sendall(json.dumps(answer).encode() + b"\n")

    # Role channels

    def serve(self, wait=0.0, entering=False):
        """Accept, drop what ended, and run queued tool calls. `entering` a sweep,
        before its recovery, only `ready` runs; the rest stay queued."""
        watched = [self.listener, self.ready_listener] + [
            channel.sock
            for channel in self.launcher.channels.values()
            if not channel.broken
        ]
        readable = select.select(watched, [], [], wait)[0]
        if self.listener in readable:
            self._accept()
        self._reap()
        self.launcher.poll((lambda tool: tool != "ready") if entering else None)
        if self.monotonic() >= self.beat_due and self.working():
            # A failure leaves the sequence where it is, which the issuer
            # refuses; the sweep's review step reports it.
            with contextlib.suppress(Exception):
                self._beat()
        if self.ready_listener in readable:  # after poll, so the state is current
            self._answer_ready()

    def _accept(self):
        try:
            connection, _ = self.listener.accept()
        except OSError:
            return
        role = None
        try:
            pid, uid = self.system.peer(connection)
            role = self.uids.get(uid)
            _require(role is not None, "unknown-uid")
            info = self.procs.inspect(pid)
            _require(info is not None and info.uid == uid, "not-running")
            cgroup, parent = self.system.unit(pid)
            # A tool's subprocess shares the uid and cgroup, but not the parent.
            _require(cgroup == UNIT.format(role) and parent == 1, "not-the-role-unit")
            process = {"boot": self.procs.boot_id(), "pid": pid, "start": info.start}
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            settings = self.config.roles[role]
            self.launcher.adopt(
                role,
                uid,
                connection,
                process,
                settings["cwd"],
                settings["approval"],
                settings["sandbox"],
            )
            self.emit({"event": "role-connected", "role": role, "pid": pid})
        except Exception as error:
            connection.close()
            reason = error.reason if isinstance(error, Denied) else type(error).__name__
            self.emit({"event": "role-refused", "role": role, "reason": reason})

    def _reap(self):
        """A broken channel loses its authority. It is closed only once the
        process is proven gone, so that nothing it holds is thrown away."""
        identity = self.host.identity
        for role, channel in list(self.launcher.channels.items()):
            if self.procs.alive(channel.process) is False:
                self.lost.add(role)
                identity.unbind(role)
                channel.close()
                del self.launcher.channels[role]
                self.emit({"event": "role-ended", "role": role})
            elif channel.broken and identity.binding(role) is not None:
                self.lost.add(role)
                identity.unbind(role)
                self.emit({"event": "role-channel-broken", "role": role})

    # Commitments

    def _offer(self, request_id, grant, body):
        """CommitmentBroker.open_root: remember it until the lead records it."""
        digest = body.get("text_sha256")  # absent from an incompatible bridge
        if (
            REQUEST_ID.match(request_id)
            and isinstance(digest, str)
            and DIGEST.match(digest)
        ):
            self.offers[request_id] = (grant, body)

    def _caller(self, peer):
        identity = self.host.identity.authenticate(peer)
        _require(identity, "unverified-requester")
        return identity["name"]

    def record_root(self, peer, request_id):
        name = self._caller(peer)
        _require(isinstance(request_id, str) and request_id in self.offers, "no-offer")
        grant, body = self.offers[request_id]
        team = self.manifest.teams[body["role"]]
        _require(name == team["lead"], "not-lead")
        _require(self.host.broker.still_ready(name), "not-ready")
        # The same on every call, or the router refuses the dedupe key.
        payload = json.dumps(
            {"request_id": request_id, "text_sha256": body["text_sha256"]},
            sort_keys=True,
        )
        task = self.host.broker.open(
            peer,
            role=body["role"],
            payload=payload,
            criteria=CRITERIA,
            authority=body["authority"],
            dedupe_key=grant,
            deadline=body["deadline"],
            grant=grant,
        )
        # So that the bridge binds it now and releases the text in this turn. The
        # next sweep repeats whatever fails here.
        with contextlib.suppress(Exception):
            self._recover()
        return task

    def work(self, peer):
        name = self._caller(peer)
        _require(
            any(name in t["workers"] for t in self.manifest.teams.values()), "unrelated"
        )
        found = []
        for message in self.host.router.inbox(self.host.tokens[name]):
            if message["type"] != "assignment":
                continue
            try:
                task = self.host.broker.inspect(peer, message["task"])
            except Denied:
                continue
            if task["attempt_id"] == message["attempt"]:
                found.append(task)
        return {"assignments": found}

    def content(self, peer, task_id):
        """The owner's words, to the accountable lead or the current assignee."""
        _require(type(task_id) is int, "bad-request")
        name = self._caller(peer)
        task = self.host.broker.inspect(peer, task_id)  # undelivered or stale: no
        record = self.host.router.commitment(task_id)
        if name != self.manifest.teams[record["role"]]["lead"]:
            _require(
                task["state"] in ("delivered", "acked", "blocked")
                and record["phase"] == "executing",
                "wrong-state",
            )
        return {"task_id": task_id, "text": self._request(task_id, record)}

    def _request(self, task_id, record):
        """Fetched from the bridge and checked against what was captured."""
        route = record["route"]
        _require(
            record["parent_id"] is None and route.startswith("slack:"), "no-content"
        )
        request_id = route[len("slack:") :]
        captured = json.loads(self.host.router.show(task_id)["payload"])
        seal, unseal = self.system.handoff()
        asked = seal(self.key, "content", {"request_id": request_id, "task": task_id})
        reply = unseal(self.key, "content-reply", self.bridge.content(asked))
        _require(
            isinstance(reply, dict)
            and set(reply) == {"request_id", "task", "text"}
            and reply["request_id"] == request_id
            and type(reply["task"]) is int
            and reply["task"] == task_id
            and isinstance(reply["text"], str)
            and len(reply["text"]) <= TEXT_LIMIT
            and _sha(reply["text"]) == captured["text_sha256"],
            "no-content",
        )
        return reply["text"]

    # Review

    def incident_ids(self):
        with self.store.lock():
            stored = self.store.read_document(INCIDENTS) or {}
        return [item["id"] for item in stored.values()]

    def assigned_stalls(self, name):
        """(incident id, attempt) of the open, unpicked stalls that `name` is the
        current coordinator for, by both the configuration and the router."""
        if name not in self.config.coordinators.values():
            return []
        try:
            rows = self.host.router.lead_incidents(self.host.tokens[name])
        except Exception:  # not an enrolled, bound lead
            return []
        return [
            (row["incident_id"], row["attempt_id"])
            for row in rows
            if row.get("coordinating") is True
            and self.config.coordinators.get(row["role"]) == name
        ]

    def _binding(self, peer, task_id):
        """What evidence for the caller's present step must name. The broker
        derives every field: the caller supplies none of it."""
        _require(type(task_id) is int, "bad-request")
        name = self._caller(peer)
        task = self.host.broker.inspect(peer, task_id)
        router = self.host.router
        commitment = router.commitment(task_id)
        team = self.manifest.teams[commitment["role"]]
        closing = name == team["lead"]
        _require(
            commitment["parent_id"] is None
            and task["state"] == "acked"
            and commitment["phase"] == ("verifying" if closing else "executing"),
            "wrong-state",
        )
        binding = {
            "version": 1,
            "stage": "closure" if closing else "work",
            "role": commitment["role"],
            "agent": name,
            "generation": router._agent(name)["generation"],
            "task": task_id,
            "attempt": 0 if closing else task["attempt_id"],
            "revision": task["revision"],
            "origin": commitment["route"],
            "authority": commitment["authority"],
            "worker_attempt": None,
            "summary_sha256": None,
        }
        outcome = pilot_outcome(
            commitment["role"], task_id, task["attempt_id"], commitment["route"]
        )
        binding["outcome_sha256"] = outcome
        if closing:  # accepts only what the worker's applied report carried
            worker = EVIDENCE.match(commitment["executor_evidence"] or "")
            _require(worker and worker[2] == outcome, "wrong-state")
            binding.update(
                worker_attempt=task["attempt_id"], summary_sha256=_sha(RECEIPT)
            )
        return binding

    def _reviews(self):
        stored = self.store.read_document(REVIEWS)
        return {} if stored is None else stored

    def request_review(self, peer, task_id, status):
        binding = self._binding(peer, task_id)
        _require(status == DONE, "bad-request")
        with self.store.lock():
            reviews = self._reviews()
            key = f"{binding['stage']}:{task_id}:{binding['attempt']}"
            reviews[key] = {"binding": binding, "status": DONE}
            self.store.write_document(REVIEWS, reviews)
        return {"status": "pending"}

    def review(self, peer, task_id):
        binding = self._binding(peer, task_id)
        with self.store.lock():
            reviews = self._reviews()
        entry = reviews.get(f"{binding['stage']}:{task_id}:{binding['attempt']}")
        if not entry or entry.get("binding") != binding:
            return {"status": "none"}
        claim = self.evidence.find(binding)
        return {
            "status": "approved" if claim else "pending",
            "evidence": claim,
            "revision": binding["revision"],
        }

    def _current(self, binding):
        router = self.host.router
        if binding["stage"] == "work":  # only the process that was sent it can use it
            process = self.host.identity.current(binding["agent"])
            if not process or self.host.dispatches.get(
                binding["task"], binding["attempt"]
            ) != (binding["agent"], *(process[key] for key in GENERATION)):
                return False
        task = router.show(binding["task"])
        phase = "verifying" if binding["stage"] == "closure" else "executing"
        return (
            task["state"] == "acked"
            and task["revision"] == binding["revision"]
            and router.commitment(binding["task"])["phase"] == phase
            and router._agent(binding["agent"])["generation"] == binding["generation"]
        )

    def _publish(self):
        """Show the reviewer what is waiting now, and nothing that is not."""
        with self.store.lock():
            reviews = self._reviews()
            kept = {
                key: entry
                for key, entry in reviews.items()
                # Any other shape may carry words: it is dropped, never published.
                if set(entry) == {"binding", "status"}
                and entry["status"] == DONE
                and self.host.router.show(entry["binding"]["task"])["state"]
                not in ENDED
            }
            if kept != reviews:
                self.store.write_document(REVIEWS, kept)
        waiting = {
            review_digest(entry["binding"]): entry
            for entry in kept.values()
            if self._current(entry["binding"])
        }
        if waiting != self.published:
            self._share(REVIEWS, waiting)
            self.published = waiting

    def _share(self, name, value):
        """Replace a file the reviewer's group reads."""
        path = os.path.join(self.config.review["dir"], name)
        _replace(path, self.config.review["gid"], value, "unsafe-review")

    def _beat(self):
        """Derive the publication from the router again, then say so. The
        sequence advances only after that, and names the exact bytes published."""
        self._publish()
        self.beats += 1
        self._share(
            BEAT,
            {
                "version": 1,
                "instance": self.instance,
                "sequence": self.beats,
                "reviews_sha256": _sha(json.dumps(self.published, sort_keys=True)),
            },
        )
        self.beat_due = self.monotonic() + self.beat_every

    # Incidents

    def _condition(self, worker, process):
        """"ok", why the worker cannot go on, or None if that is not known."""
        alive = self.procs.alive(process)
        if alive is False:
            return "gone"
        channel = self.launcher.channels.get(worker)
        if channel is None or channel.process != process:
            return None
        if channel.broken:
            return "channel-broken"
        if channel.prompts:
            return "prompt-held"
        return "ok" if alive else None

    def _incidents(self):
        """A live attempt whose worker cannot go on is its lead's incident."""
        router = self.host.router
        with self.store.lock():
            stored = self.store.read_document(INCIDENTS) or {}
        live, stuck, over = set(), {}, []
        for team in self.manifest.teams.values():
            for worker in team["workers"]:
                for pair in router.live_attempts(worker):
                    bound = self.host.dispatches.get(*pair)
                    if not bound or bound[0] != worker:
                        continue
                    key = f"{worker}:{pair[0]}:{pair[1]}"
                    live.add(key)
                    process = dict(zip(GENERATION, bound[1:]))
                    condition = self._condition(worker, process)
                    old = stored.get(key)
                    if condition == "ok":
                        if old:
                            over.append(key)
                    elif condition:
                        item = old or {"id": str(uuid.uuid4()), "lead": team["lead"]}
                        stuck[key] = (worker, pair, item)
        over += [key for key in stored if key not in live]
        incidents = {**stored, **{key: item for key, (_, _, item) in stuck.items()}}
        if incidents != stored:  # durable before the router is told
            with self.store.lock():
                self.store.write_document(INCIDENTS, incidents)
        for worker, pair, item in stuck.values():  # the router ties each one once
            router.correlate_incident(
                item["id"], worker, *pair, registrar=self.host.registrar
            )
        for key in over:
            item = incidents.pop(key)
            router.settle_incident(
                item["id"], item["lead"], True, registrar=self.host.registrar
            )
        if over:
            with self.store.lock():
                self.store.write_document(INCIDENTS, incidents)
        self.raised = sorted(key.partition(":")[0] for key in incidents)

    def _lead_state(self, lead, records):
        """(generation, condition) of a lead's process, as far as it is known."""
        channel = self.launcher.channels.get(lead)
        # An ended role's channel is dropped; its launch record still names it.
        process = channel.process if channel else records.get(lead, {}).get("process")
        generation = ":".join(str(process[k]) for k in GENERATION) if process else ""
        if process and self.procs.alive(process) is False:
            return generation, "gone"
        if channel is None:
            return generation, "absent"
        if channel.broken:
            return generation, "channel-broken"
        return generation, "prompt-held" if channel.prompts else "ok"

    def _watch_leads(self):
        """A lead that cannot or does not act is its coordinator's incident. The
        router decides and records; nothing is dispatched or replayed here."""
        records = self.launcher._records()
        self.stalls = self.host.router.watch_leads(
            {
                team["lead"]: self._lead_state(team["lead"], records)
                for team in self.manifest.teams.values()
            },
            self.config.coordinators,
            self.stall_after,
            registrar=self.host.registrar,
        )
        # Rewritten every sweep, so that the monitor can tell a quiet feed from a
        # dead one.
        _replace(
            os.path.join(self.manifest.export_dir, MONITOR),
            self.manifest.export_gid,
            {
                "schema_version": 1,
                "observed_utc": self._utc(),
                "missed_pickups": self.host.router.monitor_view(
                    registrar=self.host.registrar
                ),
            },
            "unsafe-feed",
        )

    def _recover(self):
        self.recovered = False
        self.offers = {}
        try:
            self.commitments.run_once()
        except BaseException:
            self.offers = {}  # what a failed read offered is not acted on
            raise
        self.recovered = True

    def _ask(self):
        """Turns owed: a stalled lead's coordinator, recording a root, verifying a
        returned one, and using an approval."""
        for stall in self.stalls:
            name = stall["coordinator"]
            if stall["picked"] is None and name and self.host.broker.still_ready(name):
                self.launcher.ask(
                    name,
                    f"stall:{stall['id']}",
                    f"A stalled lead needs a coordinator: incident stall-{stall['id']}."
                    " Call inbox, pickup that incident, and end your turn.",
                )
        for request_id, (_, body) in self.offers.items():
            lead = self.manifest.teams[body["role"]]["lead"]
            if self.host.broker.still_ready(lead):
                self.launcher.ask(
                    lead,
                    f"root:{request_id}",
                    "An owner request awaits your record. Call record_root with"
                    f" request_id {request_id}, authorize the task, read it with"
                    " content, assign it, and end your turn.",
                )
        router = self.host.router
        for task in router.list_tasks():
            if task["state"] != "acked" or task["role"] not in self.manifest.teams:
                continue
            if router.commitment(task["id"])["phase"] != "verifying":
                continue
            lead = self.manifest.teams[task["role"]]["lead"]
            if self.host.broker.still_ready(lead):
                self.launcher.ask(
                    lead,
                    f"close:{task['id']}:{task['revision']}",
                    f"The worker on task {task['id']} reports it done. Verify it"
                    " yourself, then call request_review with status completed, and"
                    " end your turn.",
                )
        for entry in (self.published or {}).values():
            binding = entry["binding"]
            name, number = binding["agent"], binding["task"]
            claim = self.evidence.find(binding)
            if not claim or not self.host.broker.still_ready(name):
                continue
            then = (
                "close with its evidence and revision"
                if binding["stage"] == "closure"
                else "report complete with its evidence and revision, and call ready"
            )
            self.launcher.ask(
                name,
                f"reviewed:{claim}",
                f"Your review for task {number} is approved. Call review with task_id"
                f" {number}, then {then}, and end your turn.",
            )

    def _announce(self):
        for role in list(self.launcher.channels):
            self.launcher.announce(role)

    # One sweep

    def _returns(self):
        """The progress record is health; what is owed is work, so it waits."""
        return super()._returns() if self.working() else []

    def tick(self):
        # No work until this sweep's own recovery succeeds, and the last one's
        # counts for nothing from here. Queued calls wait for the outcome; a release
        # that arrives after the recovery step was skipped waits for the next sweep.
        self.recovered = False
        self.offers = {}
        self.serve(entering=True)
        failed = []
        for name, step in (
            ("recovery", self._recover),
            ("ready", self._announce),
            ("incidents", self._incidents),
            ("leads", self._watch_leads),
            ("review", self._beat),
            ("ask", self._ask),
            ("dispatch", self.host.broker.pump),
            ("wake", self.launcher.recheck),
        ):
            try:
                if name not in GATED_STEPS or (
                    self.gate_open() and (name == "recovery" or self.recovered)
                ):
                    step()
            except Exception as error:  # its text is not repeated
                failed.append(f"{name}:{type(error).__name__}")
            self.serve()
        if failed:  # no progress record: the feed ages
            report = {"failed": failed}
        else:
            report = super().tick()
        channels = self.launcher.channels
        report.update(
            mode="run",
            released=self.gate_open(),
            connected=sorted(r for r, c in channels.items() if not c.broken),
            awaiting_root=sorted(self.offers),
            awaiting_review=sorted(self.published or {}),
            incidents=self.raised,
            stalled=[f"stall-{s['id']}" for s in self.stalls],
            uncoordinated=[f"stall-{s['id']}" for s in self.stalls if not s["coordinator"]],
            held={r: len(c.prompts) for r, c in sorted(channels.items()) if c.prompts},
        )
        return report

    def close(self):
        """Closing the channels ends every served app-server and its held prompts.
        Drafts, uncertain calls and deliveries stay on disk."""
        if self.listener is not None:
            self.listener.close()
            with contextlib.suppress(OSError):
                os.unlink(self.config.role_socket)
            self.listener = None
        if self.ready_listener is not None:
            self.ready_listener.close()
            with contextlib.suppress(OSError):
                os.unlink(ready_path(self.config))
            self.ready_listener = None
        if self.launcher is not None:
            self.launcher.close()
        super().close()
        if self.waker is not None:
            self.waker.close()
            self.waker = None


def serve(manifest, path, system, interval, stop, emit):
    config = load(path, manifest, system)
    runner = Runner(manifest, config, system, emit=emit)
    try:
        runner.open()
        notify_ready()  # both sockets listen: role units ordered after us may start
        previous, due = None, time.monotonic()
        while not stop.is_set():
            if time.monotonic() >= due:
                report = runner.tick()
                if report != previous:
                    emit(report)
                    previous = report
                due = time.monotonic() + interval
            runner.serve(min(0.5, max(0.0, due - time.monotonic())))
    finally:
        runner.close()
