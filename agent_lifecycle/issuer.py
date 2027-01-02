"""Write an evidence record on an independent reviewer's explicit approval.

    python3 -m agent_lifecycle.issuer serve
    python3 -m agent_lifecycle.issuer check DIGEST
    python3 -m agent_lifecycle.issuer approve DIGEST

`serve` is its own root service, because only root can write the evidence
directory. The broker gains nothing. It takes one request per connection and
answers only the reviewer uid in the root-owned run manifest, as the kernel
reports it. That uid can be no role, not the broker and not the bridge, so no
agent attests its own work. It reads no router, no queue and no role's file, and
it writes nothing unasked. The broker files it reads are the published
`reviews.json` and its progress file: on receiving a request and again just
before it hands out a record, it must see the broker's sequence advance over a
publication that still holds the selected digest with that binding. Those files
can only cause a refusal. Both times it also requires the current independent
authorization of that binding, which only it can read, to say what the task
record says. The last readings, and the record becoming visible, happen under
the grant writer's lock on the authorization directory (authorization_lock).

`approve` is the reviewer's client. The reviewer names the DIGEST of the binding
it reviewed, not a slot whose content can change. Client and service both require
the binding sent to have that digest. The outcome and the return are fixed by the
pilot (see evidence.py), so no agent's words can be attested.

A digest alone approves nothing. The client and, separately, the service each
require the root-owned task record of that binding and read the actual target it
names (evidence.observe), and read both again just before selecting or issuing.
`check` is the client's reading alone: it sends and writes nothing. Nothing here
judges more than the target's content digest; the rest is the reviewer's job.
"""

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import socket
import stat
import sys
import time

from .evidence import (
    BINDING,
    DIGEST,
    LIMIT,
    RECEIPT,
    authorization,
    observe,
    pilot_outcome,
    review_digest,
)
from .run import BEAT, DONE, LABEL, REVIEWS, SOCKET_DIR_MODE, load
from .runtime import DEFAULT_MANIFEST, System, _require, _trusted, _unique, emit
from .runtime import load as load_base
from .service import listen
from .supervision import Denied

DEFAULT_RUN_MANIFEST = "/etc/agent-lifecycle/run.json"
SEEN = ("task_sha256", "observed_sha256", "source_sha256")  # what a client read
REQUEST = {"approve", "digest", "binding", *SEEN}
NAME = re.compile(r"ev-[0-9a-f]{32}\.json\Z")
SOCKET_MODE = 0o660
FEED_LIMIT = 1 << 20  # bytes of the published reviews
FRESH = 5.0  # seconds the broker has to show progress, per wait
PROGRESS_FIELDS = {"version", "instance", "sequence", "reviews_sha256"}
LOCAL = ("ext4", "xfs", "tmpfs")  # where the writer's lock is known to hold


def _count(value, least):
    return type(value) is int and least <= value < 2**63


def _text(value, limit=200):
    return isinstance(value, str) and 0 < len(value) <= limit


@contextlib.contextmanager
def authorization_lock(system):
    """The grant writer's lock on the authorization directory, taken on our own
    descriptor and never waited for. Yields a check, already passed once, that
    the locked directory is still the protected one of that name."""
    directory = system.authorization_dir
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(directory, flags)
    except OSError:
        raise Denied("unauthorized") from None

    def verify():
        named = _trusted(system, directory, stat.S_ISDIR, "unauthorized")
        try:
            held, kind = os.fstat(fd), system.filesystem(fd)
        except (OSError, ValueError, IndexError):
            raise Denied("unauthorized") from None
        _require(
            os.path.samestat(held, named)
            and stat.S_IMODE(named.st_mode) == 0o700
            and (named.st_uid, named.st_gid) == (0, 0)
            and kind in LOCAL,
            "unauthorized",
        )

    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Denied("authorization-busy") from None
        except OSError:
            raise Denied("unauthorized") from None
        verify()
        yield verify
    finally:
        os.close(fd)  # which releases the lock


def _sync(directory):
    """Make a rename in `directory` durable."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Issuer:
    def __init__(
        self,
        manifest,
        config,
        system,
        clock=time.time,
        monotonic=time.monotonic,
        pause=lambda: time.sleep(0.1),
    ):
        self.manifest = manifest
        self.review = config.review
        self.system = system
        self.clock = clock
        self.monotonic = monotonic
        self.pause = pause

    def check(self):
        _require(tuple(self.system.uids()) == (0, 0, 0), "not-root")
        _trusted(self.system, self.system.evidence_dir, stat.S_ISDIR, "unsafe-evidence")
        for path in (self.system.task_dir, self.system.target_dir):
            _trusted(self.system, path, stat.S_ISDIR, "unsafe-source")
        info = _trusted(
            self.system,
            self.system.authorization_dir,
            stat.S_ISDIR,
            "unsafe-source",
        )
        _require(stat.S_IMODE(info.st_mode) == 0o700, "unsafe-source")
        gid = self.review["gid"]
        _require(
            gid not in (0, self.manifest.export_gid)
            and self.system.dedicated(self.review["uid"], gid),
            "shared-reviewer",
        )

    def _validate(self, binding):
        """Shape and membership. The broker matches every field against its router."""
        _require(isinstance(binding, dict) and set(binding) == BINDING, "bad-binding")
        team = self.manifest.teams.get(binding["role"]) if _text(binding["role"]) else None
        stage, attempt = binding["stage"], binding["attempt"]
        _require(team and stage in ("work", "closure"), "bad-binding")
        closing = stage == "closure"
        _require(
            binding["agent"] in ([team["lead"]] if closing else team["workers"]),
            "bad-binding",
        )
        _require(
            type(binding["version"]) is int
            and binding["version"] == 1
            and _count(binding["generation"], 1)
            and _count(binding["task"], 1)
            and _count(binding["revision"], 1)
            and (type(attempt) is int and attempt == 0 if closing else _count(attempt, 1))
            and isinstance(binding["outcome_sha256"], str)
            and DIGEST.match(binding["outcome_sha256"])
            and _text(binding["origin"])
            and isinstance(binding["authority"], list)
            and binding["authority"]
            and all(isinstance(a, str) and LABEL.match(a) for a in binding["authority"]),
            "bad-binding",
        )
        worker, summary = binding["worker_attempt"], binding["summary_sha256"]
        if closing:
            receipt = hashlib.sha256(RECEIPT.encode()).hexdigest()
            _require(_count(worker, 1) and summary == receipt, "bad-binding")
        else:
            _require(worker is None and summary is None, "bad-binding")
        expected = pilot_outcome(
            binding["role"],
            binding["task"],
            worker if closing else attempt,
            binding["origin"],
        )
        _require(binding["outcome_sha256"] == expected, "bad-binding")

    def _feed(self, name, missing):
        """The bytes of one of the broker's published files, safely opened."""
        broker, gid = self.manifest.broker_uid, self.review["gid"]
        directory = self.review["dir"]
        info = _trusted(
            self.system, directory, stat.S_ISDIR, "unsafe-review", owner=broker
        )
        _require(
            stat.S_IMODE(info.st_mode) == SOCKET_DIR_MODE and info.st_gid == gid,
            "unsafe-review",
        )
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            fd = os.open(os.path.join(directory, name), flags)
            try:
                found = os.fstat(fd)
                _require(
                    stat.S_ISREG(found.st_mode)
                    and stat.S_IMODE(found.st_mode) == 0o640
                    and (found.st_uid, found.st_gid) == (broker, gid)
                    and found.st_nlink == 1,
                    "unsafe-review",
                )
                with os.fdopen(fd, "rb", closefd=False) as handle:
                    data = handle.read(FEED_LIMIT + 1)
            finally:
                os.close(fd)
        except FileNotFoundError:
            raise Denied(missing) from None
        except OSError:
            raise Denied("unsafe-review") from None
        _require(len(data) <= FEED_LIMIT, "unsafe-review")
        return data

    def _sample(self, digest):
        """One reading: (broker instance, sequence), or None if the progress
        names other bytes than are published. Refuses unless `digest` is
        published with the binding it names."""
        progress = self._feed(BEAT, "stale-progress")
        data = self._feed(REVIEWS, "stale-review")
        try:
            beat = json.loads(progress, object_pairs_hook=_unique)
            waiting = json.loads(data, object_pairs_hook=_unique)
        except (ValueError, RecursionError, Denied):
            raise Denied("unsafe-review") from None
        _require(isinstance(waiting, dict) and digest in waiting, "stale-review")
        entry = waiting[digest]
        _require(
            isinstance(entry, dict)
            and set(entry) == {"binding", "status"}
            and entry["status"] == DONE
            and review_digest(entry["binding"]) == digest,
            "crossed-review",
        )
        _require(
            isinstance(beat, dict)
            and set(beat) == PROGRESS_FIELDS
            and type(beat["version"]) is int
            and beat["version"] == 1
            and _text(beat["instance"])
            and _count(beat["sequence"], 1),
            "unsafe-review",
        )
        if beat["reviews_sha256"] != hashlib.sha256(data).hexdigest():
            return None
        return beat["instance"], beat["sequence"]

    def _follows(self, sample, earlier):
        """The same broker instance, not gone back."""
        _require(
            sample[0] == earlier[0] and sample[1] >= earlier[1], "stale-progress"
        )

    def _live(self, digest, admitted=None):
        """Wait, briefly, to see the broker advance over a publication that
        holds `digest`. A file that merely looks recent proves nothing."""
        started, first = self.monotonic(), None
        while True:
            sample = self._sample(digest)
            if sample:
                first = first or sample
                self._follows(sample, first)
                if admitted:
                    self._follows(sample, admitted)
                if sample[1] > first[1]:
                    return sample
            _require(self.monotonic() - started < FRESH, "stale-progress")
            self.pause()

    def _authorized(self, binding, seen):
        """The identity of the current grant, which must say what the task
        record says."""
        content, identity = authorization(self.system, binding)
        _require(content == seen["content_sha256"], "unauthorized")
        return identity

    def issue(self, uid, digest, binding, read):
        """The reference of a new record. `uid` must come from the kernel,
        `digest` is the one the reviewer selected, and `read` is what the
        reviewer's client saw (SEEN). This service reads both files for itself."""
        _require(uid == self.review["uid"], "not-the-reviewer")
        self._validate(binding)
        _require(digest == review_digest(binding), "wrong-digest")
        admitted = self._live(digest)
        now = self.clock()
        seen = observe(self.system, binding, now)
        _require(read == {k: seen[k] for k in SEEN}, "source-changed")
        grant = self._authorized(binding, seen)
        proof = {
            "review_sha256": digest,
            "task_sha256": seen["task_sha256"],
            "expected_sha256": seen["expected_sha256"],
            "observed_sha256": seen["observed_sha256"],
        }
        latest = self._live(digest, admitted)  # the last wait, before the lock
        with authorization_lock(self.system) as verify:
            return self._commit(binding, now, seen, grant, proof, latest, verify)

    def _commit(self, binding, issued, seen, grant, proof, latest, verify):
        """Under the lock: return the record already issued for `binding`, or
        make a new one visible. Nothing here waits."""
        directory, now = self.system.evidence_dir, self.clock()
        for name in os.listdir(directory):
            if not NAME.match(name):
                continue
            path = os.path.join(directory, name)
            try:
                with open(path, encoding="utf-8") as handle:
                    record = json.loads(handle.read(LIMIT + 1))
                expired = record["expires"] <= now
                same = {k: record[k] for k in BINDING} == binding
            except (OSError, ValueError, KeyError, TypeError):
                continue  # not ours to judge, and the broker refuses it anyway
            if expired:
                os.unlink(path)  # it can never be accepted again
            elif same:
                if any(record.get(k) != v for k, v in proof.items()):
                    os.unlink(path)  # its source is no longer what it was
                    raise Denied("source-changed")
                self._unchanged(
                    binding, seen, grant, latest, verify, record["expires"]
                )
                _sync(directory)  # its first rename may never have been synced
                return name[:-5]  # a retried approval, with its original expiry
        reference = "ev-" + secrets.token_hex(16)
        record = {
            **binding,
            **proof,
            "reference": reference,
            "issued": issued,
            "expires": min(issued + self.review["ttl"], seen["expires"]),
        }
        data = json.dumps(record, sort_keys=True).encode()
        _require(len(data) <= LIMIT, "bad-binding")
        path = os.path.join(directory, reference + ".json")
        temporary = path + ".new"
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                os.fchmod(handle.fileno(), 0o644)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            self._unchanged(binding, seen, grant, latest, verify, record["expires"])
            os.replace(temporary, path)
            _sync(directory)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise
        return reference

    def _unchanged(self, binding, seen, grant, latest, verify, expires):
        """The last readings before a record is handed out, under the lock.
        `latest` is the progress last waited for, just before it was taken."""
        digest = review_digest(binding)
        _require(
            observe(self.system, binding, self.clock()) == seen, "source-changed"
        )
        _require(self._authorized(binding, seen) == grant, "source-changed")
        sample = self._sample(digest)
        _require(sample, "stale-progress")
        self._follows(sample, latest)
        verify()
        _require(self.clock() < expires, "expired")

    def serve_once(self, listener):
        connection, _ = listener.accept()
        with connection, contextlib.suppress(OSError):
            connection.settimeout(5)
            _, uid = self.system.peer(connection)
            if uid != self.review["uid"]:
                return  # closed unanswered, and nothing it sent is read
            data = b""
            while not data.endswith(b"\n") and len(data) <= LIMIT:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                data += chunk
            try:
                _require(len(data) <= LIMIT and data.endswith(b"\n"), "bad-request")
                request = json.loads(data, object_pairs_hook=_unique)
                _require(
                    isinstance(request, dict)
                    and set(request) == REQUEST
                    and request["approve"] is True,
                    "bad-request",
                )
                reference = self.issue(
                    uid,
                    request["digest"],
                    request["binding"],
                    {k: request[k] for k in SEEN},
                )
                answer = {"ok": True, "reference": reference}
            except Denied as denial:
                answer = {"ok": False, "reason": denial.reason}
            except Exception:
                answer = {"ok": False, "reason": "refused"}
            connection.sendall(json.dumps(answer).encode() + b"\n")


def serve(issuer):
    issuer.check()
    path = issuer.review["socket"]
    _trusted(issuer.system, os.path.dirname(path), stat.S_ISDIR, "unsafe-socket")
    with contextlib.suppress(FileNotFoundError):
        _require(stat.S_ISSOCK(os.lstat(path).st_mode), "unsafe-socket")
        os.unlink(path)
    with listen(path, SOCKET_MODE) as listener:
        os.chown(path, -1, issuer.review["gid"])
        while True:
            issuer.serve_once(listener)


def _published(review, digest):
    """The waiting binding that has `digest`, as it is published now."""
    with open(os.path.join(review["dir"], "reviews.json"), encoding="utf-8") as handle:
        waiting = json.load(handle, object_pairs_hook=_unique)
    _require(isinstance(waiting, dict) and digest in waiting, "stale-review")
    binding = waiting[digest]["binding"]
    _require(isinstance(binding, dict) and set(binding) == BINDING, "bad-binding")
    _require(review_digest(binding) == digest, "wrong-digest")
    return binding


def select(review, digest, system, clock=time.time):
    """Read only: the published binding and what its task record and target show
    now. Only the reviewer's own account, in its own group alone, may select."""
    uid, gid = review["uid"], review["gid"]
    _require(
        set(system.uids()) == {uid}
        and set(system.gids()) == {gid}
        and set(system.groups()) <= {gid},
        "not-the-reviewer",
    )
    binding = _published(review, digest)
    return binding, observe(system, binding, clock())


def approve(review, digest, system, clock=time.time):
    """The reviewer's side: send the published binding that has `digest`, with
    what was read for it, provided neither has changed."""
    binding, seen = select(review, digest, system, clock)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(20)  # the service waits for the broker twice
        client.connect(review["socket"])
        _require(
            select(review, digest, system, clock) == (binding, seen), "source-changed"
        )
        request = {
            "approve": True,
            "digest": digest,
            "binding": binding,
            **{k: seen[k] for k in SEEN},
        }
        client.sendall(json.dumps(request).encode() + b"\n")
        with client.makefile("rb") as answers:
            return json.loads(answers.readline(LIMIT))


def main(argv=None, system=None):
    parser = argparse.ArgumentParser(prog="agent_lifecycle.issuer")
    parser.add_argument("--manifest", default=DEFAULT_MANIFEST)
    parser.add_argument("--run-manifest", default=DEFAULT_RUN_MANIFEST)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve")
    commands.add_parser("check").add_argument("digest")
    commands.add_parser("approve").add_argument("digest")
    options = parser.parse_args(argv)
    system = system or System()
    try:
        manifest = load_base(options.manifest, system)
        config = load(options.run_manifest, manifest, system)
        if options.command == "serve":
            serve(Issuer(manifest, config, system))
            return 0
        if options.command == "check":
            _, seen = select(config.review, options.digest, system)
            emit({"ok": True, **seen})
            return 0
        answer = approve(config.review, options.digest, system)
        emit(answer)
        return 0 if answer.get("ok") is True else 2
    except Denied as denial:
        emit({"ok": False, "reason": denial.reason}, sys.stderr)
    except Exception as error:  # no file's or peer's text is repeated
        emit({"ok": False, "reason": type(error).__name__}, sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
