"""The broker runtime: `python3 -m agent_lifecycle.runtime --check | --shadow | --run`.

It runs only as the unprivileged broker the manifest names, with no capability.
Root is refused. The manifest and the routing bindings are root's to change; the
state and the lead tokens are the broker's own.

--check validates all of that. It writes nothing and starts nothing.

--shadow assembles Host and publishes the observer's metrics. It starts no
process, enrolls and registers nobody, dispatches nothing, returns nothing and
replaces nothing. It only reads which returns are still owed.

--run is explicit and also reads a second root-owned file. See run.py.

--check-ready asks the running --run broker whether every role is ready, waiting
only while the broker says it is initializing. It writes nothing and launches no role; it only asks systemd to show unit state.

The observer here shares this process, so it is not an independent judge: the
monitor must age observer_timestamp_seconds against its own clock.
"""

import argparse
import datetime
import grp
import hashlib
import json
import os
import pwd
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass

from .observer import Observer
from .process import Processes
from .service import Host
from .state import ROLE_NAME, StateError, Store
from .supervision import Denied

DEFAULT_MANIFEST = "/etc/agent-lifecycle/runtime.json"
PROGRESS = "progress.json"
OBSERVER = "observer.json"
METRICS = "metrics.prom"
FEED_MODE = 0o2750  # the reader group enters and reads; only the broker writes
RETURNS = ("pending", "sending", "uncertain", "failed")
FIELDS = {
    "version",
    "broker_uid",
    "state_dir",
    "export_dir",
    "export_gid",
    "routing_bindings",
    "teams",
    "roles",
}
TEAM = {"lead", "workers", "token_file"}
ROLE = {"uid"}


class System:
    """What the host is. Tests substitute it; no option or variable does."""

    platform = sys.platform
    anchor = "/"  # trust is checked from a path up to here

    def uids(self):
        return os.getresuid()

    def egid(self):
        return os.getegid()

    def capabilities(self):
        """Everything held or able to be passed on. Unreadable is not zero."""
        wanted = {"CapInh:", "CapPrm:", "CapEff:", "CapAmb:"}
        held = 0
        with open("/proc/self/status", encoding="ascii") as handle:
            for line in handle:
                fields = line.split()
                if fields and fields[0] in wanted:
                    held |= int(fields[1], 16)
                    wanted.discard(fields[0])
        _require(not wanted, "unsupported-isolation")
        return held

    def lstat(self, path):
        return os.lstat(path)

    def bindings(self, path):
        from routing import FileBindings

        return FileBindings(path, trusted_uid=0, root=self.anchor)

    # Used only by --run.

    def peer(self, connection):
        """(pid, uid) of whoever connected, from the kernel."""
        data = connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        pid, uid, _ = struct.unpack("3i", data)
        return pid, uid

    def unit(self, pid):
        """(cgroup path, parent pid) of a process."""
        with open(f"/proc/{pid}/cgroup", encoding="ascii") as handle:
            groups = [line.strip() for line in handle if line.startswith("0::")]
        with open(f"/proc/{pid}/stat", "rb") as handle:
            parent = int(handle.read().rsplit(b")", 1)[1].split()[1])
        return (groups[0][3:] if len(groups) == 1 else None), parent

    # Used only by --check-ready.

    ready_timeout = 85.0  # the whole check, retries included; under 90 seconds

    def service(self, name, timeout):
        """(ActiveState, MainPID, InvocationID), read from systemd."""
        shown = subprocess.run(
            [
                "/usr/bin/systemctl",
                "show",
                "--property=ActiveState,MainPID,InvocationID",
                "--",
                name,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=True,
            env={"LC_ALL": "C"},
        )
        fields = dict(
            line.split("=", 1) for line in shown.stdout.decode("ascii").splitlines()
        )
        return fields["ActiveState"], int(fields["MainPID"]), fields["InvocationID"]

    def commitments(self):
        from commitment_broker import CommitmentBroker

        return CommitmentBroker

    def handoff(self):
        """(seal, unseal) for the messages shared with the bridge."""
        from commitment_handoff import seal, unseal

        return seal, unseal

    # Root's. A trusted deployment service writes the work release here; nothing
    # in this package does.
    release_dir = "/run/agent-work-release"
    # Root's. Only the issuer writes here, on a reviewer's approval.
    evidence_dir = "/var/lib/agent-evidence"
    # Root's, managed outside this package; nothing here writes them.
    task_dir = "/var/lib/agent-review-tasks"
    target_dir = "/var/lib/agent-review-targets"
    # Root's and closed to everyone else (0700). Only the issuer reads it.
    authorization_dir = "/etc/agent-review-authorizations"

    # Used only by the issuer and the reviewer's client.

    def filesystem(self, fd):
        """The type of the mount an open descriptor is on, or None."""
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as handle:
            wanted = [l.split()[1] for l in handle if l.startswith("mnt_id:")]
        with open("/proc/self/mountinfo", "rb") as handle:
            for line in handle:
                fields = line.decode("utf-8", "replace").split()
                if fields[:1] == wanted:
                    return fields[fields.index("-") + 1]
        return None

    def gids(self):
        return os.getresgid()

    def groups(self):
        return os.getgroups()

    def dedicated(self, uid, gid):
        """True if `uid` is one account, `gid` is its primary group, and neither
        shares a group with anyone. Only accounts the host can list are seen."""
        accounts = pwd.getpwall()
        mine = [a for a in accounts if a.pw_uid == uid]
        if len(mine) != 1 or mine[0].pw_gid != gid:
            return False
        if any(a.pw_gid == gid and a.pw_uid != uid for a in accounts):
            return False
        name = mine[0].pw_name
        for group in grp.getgrall():
            members = set(group.gr_mem)
            if members - {name} if group.gr_gid == gid else name in members:
                return False
        return True


@dataclass(frozen=True)
class Manifest:
    broker_uid: int
    state_dir: str
    export_dir: str
    export_gid: int
    routing_bindings: str
    teams: dict
    roles: dict


def _require(condition, reason):
    if not condition:
        raise Denied(reason)


def _unprivileged(system):
    """Returns the one uid this process is."""
    _require(system.platform.startswith("linux"), "unsupported-isolation")
    uids = system.uids()
    _require(0 not in uids, "root-refused")
    _require(len(set(uids)) == 1, "unsupported-isolation")
    _require(system.capabilities() == 0, "capabilities-refused")
    return uids[0]


def _trusted(system, path, kind, reason, owner=0):
    """`path` is what it says. `owner` owns it; only root, or that owner, can
    change anything above it."""
    _require(
        isinstance(path, str)
        and "\0" not in path
        and os.path.isabs(path)
        and os.path.normpath(path) == path
        and not path.startswith("//")
        and path != "/",
        reason,
    )
    current, target = path, None
    while True:
        try:
            info = system.lstat(current)
        except OSError:
            raise Denied(reason) from None
        if target is None:
            target = info
            _require(kind(info.st_mode) and info.st_uid == owner, reason)
        else:
            _require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, owner), reason)
        _require(not info.st_mode & 0o022, reason)
        if current in (system.anchor, "/"):
            return target
        current = os.path.dirname(current)


def _unique(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs), "bad-manifest")
    return result


def _id(value):
    return type(value) is int and 0 < value < 2**32 - 1


def load(path, system):
    """Parse the manifest. Its trust is checked before a byte of it is read."""
    _trusted(system, path, stat.S_ISREG, "untrusted-manifest")
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle, object_pairs_hook=_unique)
    except (OSError, ValueError, RecursionError):
        raise Denied("bad-manifest") from None
    _require(
        isinstance(data, dict)
        and set(data) == FIELDS
        and type(data["version"]) is int
        and data["version"] == 1,
        "bad-manifest",
    )
    for key in ("state_dir", "export_dir", "routing_bindings"):
        _require(isinstance(data[key], str), "bad-manifest")
    _require(_id(data["broker_uid"]) and _id(data["export_gid"]), "bad-manifest")
    teams, roles = data["teams"], data["roles"]
    _require(isinstance(teams, dict) and teams, "bad-manifest")
    _require(isinstance(roles, dict) and roles, "bad-manifest")

    members = []
    for name, team in teams.items():
        _require(ROLE_NAME.match(name), "bad-team")
        _require(isinstance(team, dict) and set(team) == TEAM, "bad-team")
        _require(isinstance(team["workers"], list), "bad-team")
        named = [team["lead"], *team["workers"]]
        _require(
            all(isinstance(n, str) and ROLE_NAME.match(n) for n in named), "bad-team"
        )
        members += named
    _require(len(members) == len(set(members)), "ambiguous-role-binding")

    for name, role in roles.items():
        _require(ROLE_NAME.match(name), "bad-role")
        _require(isinstance(role, dict) and set(role) == ROLE, "bad-role")
        _require(name in members, "unbound-role")
        _require(_id(role["uid"]) and role["uid"] != data["broker_uid"], "shared-uid")
    uids = [role["uid"] for role in roles.values()]
    _require(len(uids) == len(set(uids)), "shared-uid")
    return Manifest(
        data["broker_uid"],
        data["state_dir"],
        data["export_dir"],
        data["export_gid"],
        data["routing_bindings"],
        teams,
        roles,
    )


def _token(system, path, broker):
    info = _trusted(system, path, stat.S_ISREG, "unsafe-token", owner=broker)
    _require(not info.st_mode & 0o077 and info.st_nlink == 1, "unsafe-token")
    try:
        with open(path, encoding="ascii") as handle:
            token = handle.read(4096).strip()
    except (OSError, ValueError):
        raise Denied("unsafe-token") from None
    _require(token, "unsafe-token")
    return token


def check(manifest, system):
    """Everything that can be established without writing. Returns the bindings."""
    broker = _unprivileged(system)
    _require(broker == manifest.broker_uid, "not-the-broker")

    info = _trusted(
        system, manifest.state_dir, stat.S_ISDIR, "unsafe-directory", owner=broker
    )
    _require(not info.st_mode & 0o077, "unsafe-directory")
    info = _trusted(
        system, manifest.export_dir, stat.S_ISDIR, "unsafe-feed", owner=broker
    )
    _require(
        stat.S_IMODE(info.st_mode) == FEED_MODE
        and info.st_gid == manifest.export_gid
        and manifest.export_gid != system.egid(),  # a group for readers alone
        "unsafe-feed",
    )
    pair = (manifest.state_dir, manifest.export_dir)
    _require(os.path.commonpath(pair) not in pair, "shared-path")

    _trusted(system, manifest.routing_bindings, stat.S_ISREG, "untrusted-bindings")
    try:
        from routing import BindingUnavailable
        from routing.commitments import CommitmentRouter  # noqa: F401
    except ImportError:
        raise Denied("routing-unavailable") from None
    bindings = system.bindings(manifest.routing_bindings)
    for name, team in manifest.teams.items():
        token = _token(system, team["token_file"], broker)
        try:
            bound = bindings.binding(name)
        except BindingUnavailable:
            raise Denied("unbound-lead") from None
        digest = hashlib.sha256(token.encode()).hexdigest()
        _require(tuple(bound) == (team["lead"], digest), "unbound-lead")
    return bindings


def _refuse(*_):
    return False  # shadow mode verifies no evidence, so nothing closes


class Shadow:
    def __init__(
        self,
        manifest,
        system,
        procs=None,
        clock=time.time,
        monotonic=time.monotonic,
    ):
        self.manifest = manifest
        self.system = system
        self.procs = procs or Processes()
        self.clock = clock
        self.monotonic = monotonic
        self.host = self.observer = None
        self.instance = str(uuid.uuid4())
        self.sequence = 0

    def open(self):
        """All checks, then Host. Nothing is enrolled or started."""
        bindings = check(self.manifest, self.system)
        # So that no database or its journal is ever created readable.
        previous = os.umask(0o077)
        try:
            self._open(bindings)
        finally:
            os.umask(previous)

    def _open(self, bindings):
        manifest = self.manifest
        self.store = Store(manifest.state_dir)
        self.host = Host(
            manifest.state_dir,
            [role["uid"] for role in manifest.roles.values()],
            bindings=bindings,
            teams={
                name: {"lead": team["lead"], "workers": tuple(team["workers"])}
                for name, team in manifest.teams.items()
            },
            verify=_refuse,
            verifier=_refuse,
            procs=self.procs,
            clock=self.clock,
        )
        self.observer = Observer(
            os.path.join(manifest.state_dir, PROGRESS),
            os.path.join(manifest.state_dir, OBSERVER),
            self.monotonic,
            self._utc,
            self._probe,
        )

    def _utc(self):
        return datetime.datetime.fromtimestamp(
            self.clock(), datetime.timezone.utc
        ).isoformat()

    def _probe(self):
        try:
            info = self.procs.inspect(os.getpid())
        except (OSError, ValueError, IndexError):
            return None
        return info and ("running", info.start)

    def _returns(self):
        """Returns still owed, read only. Nothing is sent or reconciled."""
        router = self.host.router
        owed = []
        for task in router.list_tasks():
            status = router.return_status(task["id"])
            if status in RETURNS:
                owed.append({"task_id": task["id"], "status": status})
        return owed

    def tick(self):
        """One sweep. Progress is recorded only if all of it succeeded."""
        report = {"mode": "shadow", "returns": self._returns()}
        self.sequence += 1
        with self.store.lock():
            self.store.write_document(
                PROGRESS,
                {
                    "schema_version": 1,
                    "instance_id": self.instance,
                    "sequence": self.sequence,
                    "last_success_utc": self._utc(),
                },
            )
        sample = self.observer.check()
        self.observer.export(
            sample,
            os.path.join(self.manifest.export_dir, METRICS),
            gid=self.manifest.export_gid,
        )
        report["supervisor"] = sample["status"]
        return report

    def close(self):
        if self.host is not None:
            self.host.close()
            self.host = None


def parser():
    top = argparse.ArgumentParser(prog="agent_lifecycle.runtime")
    mode = top.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="validate only")
    mode.add_argument("--shadow", action="store_true", help="observe and export only")
    mode.add_argument("--run", action="store_true", help="serve the role services")
    mode.add_argument(
        "--check-ready", action="store_true", help="ask the running broker once"
    )
    top.add_argument("--manifest", default=DEFAULT_MANIFEST)
    top.add_argument("--run-manifest", default="/etc/agent-lifecycle/run.json")
    top.add_argument("--interval", type=float, default=10.0)
    return top


def emit(value, stream=None):
    print(json.dumps(value, sort_keys=True), file=stream or sys.stdout, flush=True)


def main(argv=None, system=None):
    options = parser().parse_args(argv)
    system = system or System()
    # Well inside the observer's 60 second staleness bound.
    if not 1 <= options.interval <= 30:
        emit({"ok": False, "reason": "bad-interval"}, sys.stderr)
        return 2
    shadow = None
    try:
        _unprivileged(system)  # before anything is read
        manifest = load(options.manifest, system)
        if options.check:
            check(manifest, system)
            emit({"ok": True, "roles": sorted(manifest.roles)})
            return 0
        if options.check_ready:
            from . import run

            roles = run.check_ready(manifest, options.run_manifest, system)
            emit({"ok": True, "roles": roles})
            return 0
        stop = threading.Event()
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, lambda *_: stop.set())
        if options.run:
            from . import run

            run.serve(
                manifest, options.run_manifest, system, options.interval, stop, emit
            )
            return 0
        shadow = Shadow(manifest, system)
        shadow.open()
        previous = None
        while True:
            report = shadow.tick()
            if report != previous:
                emit(report)
                previous = report
            if stop.wait(options.interval):
                return 0
    except Denied as denial:
        emit({"ok": False, "reason": denial.reason}, sys.stderr)
        return 2
    except (StateError, OSError) as error:
        emit({"ok": False, "reason": type(error).__name__}, sys.stderr)
        return 2
    except Exception as error:  # a router's or a database's text is not repeated
        emit({"ok": False, "reason": type(error).__name__}, sys.stderr)
        return 2
    finally:
        if shadow is not None:
            shadow.close()


if __name__ == "__main__":
    sys.exit(main())
