"""Completion evidence the broker checks for itself, for --run.

An agent presents only `ev-<32 hex>:<outcome sha256>`. The record it names is
`<evidence_dir>/<reference>.json`, which only root can write: an independent
verifier puts it there. No agent text is evidence. With no such record, which is
the case until a trusted source exists, everything is refused.

A record binds one stage ("work" by the worker, "closure" by the receiving lead
at attempt 0) to the role, agent, identity generation, task, attempt, revision,
outcome, originating route and authority, and expires. A closure also names the
worker attempt it accepts and the digest of the only summary that may be sent.
A record also names the review digest of its binding, the digest of the task
record it was checked against, the expected and observed results and when it was
issued. `observe` is that check, for the reviewer's client and the issuer:
`<task_dir>/<review digest>.json` holds the exact binding of one stage of one
task and says which file under `target_dir` must have which content digest. Both
are root's and read-only. A closure must expect the same result as the work it
accepts.

A reference is consumed by the one binding it matched; presenting it again for
exactly that binding changes nothing. That reserves the binding before the
router applies it. If it never does and the reserved record expires, a fresh
record for the same binding may take its place. An applied one is never replaced.
"""

import contextlib
import hashlib
import json
import math
import os
import re
import sqlite3
import stat

from .runtime import _require, _trusted, _unique
from .supervision import Denied

DATABASE = "evidence.db"
LIMIT = 4096
ARTIFACT_LIMIT = 16 * 1024 * 1024
EVIDENCE = re.compile(r"(ev-[0-9a-f]{32}):([0-9a-f]{64})\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
ARTIFACT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
KIND = "artifact-sha256"  # the only supported verification
TASK_FIELDS = {
    "version",
    "kind",
    "binding",
    "artifact",
    "expected_sha256",
    "not_before",
    "expires",
}
BINDING = {
    "version",
    "stage",
    "role",
    "agent",
    "generation",
    "task",
    "attempt",
    "revision",
    "outcome_sha256",
    "origin",
    "authority",
    "worker_attempt",
    "summary_sha256",
}
FIELDS = BINDING | {
    "reference",
    "review_sha256",
    "task_sha256",
    "expected_sha256",
    "observed_sha256",
    "issued",
    "expires",
}


RECEIPT = "Completed and verified."  # the pilot's only return


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def pilot_outcome(role, task, attempt, origin):
    """The only outcome the pilot knows: this worker attempt completed."""
    return hashlib.sha256(
        _canonical(["completed", role, task, attempt, origin])
    ).hexdigest()


def review_digest(binding):
    """What a reviewer selects: it names this binding and no other."""
    return hashlib.sha256(_canonical(binding)).hexdigest()


def _same(record, expected):
    """True equals 1 in Python, so the types must match too."""
    return all(
        type(record[key]) is type(value) and record[key] == value
        for key, value in expected.items()
    )


def _time(value):
    return type(value) in (int, float) and math.isfinite(value)


def _identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _sealed(system, path, limit, reason, modes=(0o444,)):
    """(bytes, identity) of a root-owned, read-only, singly linked regular file
    that no one but root can replace. Anything else is refused."""
    named = _trusted(system, path, stat.S_ISREG, reason)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            before = os.fstat(handle.fileno())
            _require(
                stat.S_ISREG(before.st_mode)
                and stat.S_IMODE(before.st_mode) in modes
                and before.st_nlink == 1
                and (before.st_dev, before.st_ino) == (named.st_dev, named.st_ino)
                and before.st_size <= limit,
                reason,
            )
            data = handle.read(limit + 1)
            after = os.fstat(handle.fileno())
        current = os.lstat(path)
    except OSError:
        raise Denied(reason) from None
    _require(
        len(data) == before.st_size
        and _identity(before) == _identity(after) == _identity(current),
        reason,
    )
    return data, _identity(before)


def observe(system, binding, now):
    """Read the task record and then the actual target, both afresh. The binding
    names no path: only its digest says which record must exist and agree.

    Returns digests and the record's expiry, never content. `source_sha256` is
    of both files' identities: an equal file put in place of either changes it.
    """
    name = review_digest(binding) + ".json"
    data, source = _sealed(
        system, os.path.join(system.task_dir, name), LIMIT, "untrusted-task"
    )
    try:
        task = json.loads(data, object_pairs_hook=_unique)
    except (ValueError, RecursionError, Denied):
        raise Denied("bad-task") from None
    _require(isinstance(task, dict) and set(task) == TASK_FIELDS, "bad-task")
    _require(task["kind"] == KIND, "unsupported-source")
    _require(
        type(task["version"]) is int
        and task["version"] == 1
        and isinstance(task["artifact"], str)
        and ARTIFACT.match(task["artifact"])
        and isinstance(task["expected_sha256"], str)
        and DIGEST.match(task["expected_sha256"])
        and _time(task["not_before"])
        and _time(task["expires"]),
        "bad-task",
    )
    # As JSON, so that true is not 1.
    _require(_canonical(task["binding"]) == _canonical(binding), "crossed-task")
    _require(task["not_before"] <= now < task["expires"], "stale-task")
    content, target = _sealed(
        system,
        os.path.join(system.target_dir, task["artifact"]),
        ARTIFACT_LIMIT,
        "untrusted-target",
    )
    observed = hashlib.sha256(content).hexdigest()
    _require(observed == task["expected_sha256"], "target-mismatch")
    return {
        "task_sha256": hashlib.sha256(data).hexdigest(),
        "content_sha256": hashlib.sha256(_canonical(task)).hexdigest(),
        "expected_sha256": task["expected_sha256"],
        "observed_sha256": observed,
        "expires": task["expires"],
        "source_sha256": hashlib.sha256(_canonical([source, target])).hexdigest(),
    }


def authorization(system, binding):
    """(content digest, identity digest) of the current independent grant of
    `binding`, which only root can read. It is shaped like a task record, and
    the issuer requires the same content."""
    directory = system.authorization_dir
    info = _trusted(system, directory, stat.S_ISDIR, "unauthorized")
    _require(stat.S_IMODE(info.st_mode) == 0o700, "unauthorized")
    data, identity = _sealed(
        system,
        os.path.join(directory, review_digest(binding) + ".json"),
        LIMIT,
        "unauthorized",
        modes=(0o400, 0o444),
    )
    try:
        grant = json.loads(data, object_pairs_hook=_unique)
    except (ValueError, RecursionError, Denied):
        raise Denied("unauthorized") from None
    return (
        hashlib.sha256(_canonical(grant)).hexdigest(),
        hashlib.sha256(_canonical(identity)).hexdigest(),
    )


class Evidence:
    def __init__(self, system, state_dir, clock):
        self.system = system
        self.clock = clock
        self.path = os.path.join(state_dir, DATABASE)
        self.router = None  # the host sets it once the router exists
        with self._db() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS consumed (reference TEXT PRIMARY KEY,"
                " stage TEXT, task INTEGER, attempt INTEGER, revision INTEGER,"
                " record TEXT, UNIQUE (stage, task, attempt, revision))"
            )
        os.chmod(self.path, 0o600)

    @contextlib.contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            yield db
        finally:
            db.close()

    def _record(self, evidence):
        """The unexpired record `evidence` names, or a refusal."""
        match = EVIDENCE.match(evidence) if isinstance(evidence, str) else None
        _require(match, "unverified-evidence")
        reference, outcome = match.groups()
        path = os.path.join(self.system.evidence_dir, reference + ".json")
        _trusted(self.system, path, stat.S_ISREG, "untrusted-evidence")
        with open(path, encoding="utf-8") as handle:
            text = handle.read(LIMIT + 1)
        _require(len(text) <= LIMIT, "unverified-evidence")
        record = json.loads(text, object_pairs_hook=_unique)
        _require(isinstance(record, dict) and set(record) == FIELDS, "unverified-evidence")
        _require(
            _same(
                record,
                {
                    "version": 1,
                    "reference": reference,
                    "outcome_sha256": outcome,
                    "review_sha256": review_digest({k: record[k] for k in BINDING}),
                },
            )
            and all(
                isinstance(record[k], str) and DIGEST.match(record[k])
                for k in ("task_sha256", "expected_sha256", "observed_sha256")
            )
            and record["observed_sha256"] == record["expected_sha256"]
            and _time(record["issued"])
            and _time(record["expires"])
            and record["issued"] <= self.clock() < record["expires"],
            "unverified-evidence",
        )
        return record

    def precheck(self, task_id, attempt_id, revision, evidence):
        """The broker's early gate on a worker's completion. Consumes nothing."""
        try:
            return _same(
                self._record(evidence),
                {
                    "stage": "work",
                    "task": task_id,
                    "attempt": attempt_id,
                    "revision": revision,
                },
            )
        except Exception:
            return False

    def verify(self, context, evidence):
        """The router's check, inside its report or close. It reads the router."""
        try:
            record = self._record(evidence)
            task, attempt = context["task"], context["attempt"]
            commitment = self.router.commitment(task)
            expected = {
                "stage": "closure" if attempt == 0 else "work",
                "role": commitment["role"],
                "agent": context["agent"],
                "generation": context["generation"],
                "task": task,
                "attempt": attempt,
                "revision": context["revision"],
                "origin": commitment["route"],
                "authority": commitment["authority"],
                "worker_attempt": None,
            }
            summary = record["summary_sha256"]
            if attempt == 0 and commitment["parent_id"] is None:
                _require(
                    isinstance(summary, str) and DIGEST.match(summary),
                    "unverified-evidence",
                )
            else:
                expected["summary_sha256"] = None
            if attempt == 0 and commitment["phase"] == "verifying":
                # The outcome the worker's applied report carried, and no other.
                worker = EVIDENCE.match(commitment["executor_evidence"] or "")
                _require(
                    worker and worker[2] == record["outcome_sha256"],
                    "unverified-evidence",
                )
                expected["worker_attempt"] = self.router.show(task)["attempt_id"]
                # The result the accepted work was checked against, and no
                # other. The target was read again for this record.
                accepted = self._consumed(worker[1])
                _require(
                    accepted["stage"] == "work" and accepted["task"] == task,
                    "unverified-evidence",
                )
                expected["expected_sha256"] = accepted["expected_sha256"]
            _require(_same(record, expected), "unverified-evidence")
            return self._consume(record)
        except Exception:
            return False

    def _consumed(self, reference):
        with self._db() as db:
            row = db.execute(
                "SELECT record FROM consumed WHERE reference=?", (reference,)
            ).fetchone()
        _require(row, "unverified-evidence")
        return json.loads(row[0])

    def _consume(self, record):
        """True for the one binding a reference was first used for."""
        text = json.dumps(record, sort_keys=True)
        key = tuple(record[k] for k in ("stage", "task", "attempt", "revision"))
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")  # closing without COMMIT rolls back
            row = db.execute(
                "SELECT record FROM consumed WHERE reference=?", (record["reference"],)
            ).fetchone()
            if row:
                return row[0] == text
            held = db.execute(
                "SELECT reference, record FROM consumed WHERE stage=? AND task=?"
                " AND attempt=? AND revision=?",
                key,
            ).fetchone()
            if held:
                # A second record for the same thing counts only once the first
                # has expired without the router ever applying it.
                if self.clock() < json.loads(held[1])["expires"]:
                    return False
                if self._applied(held[0], json.loads(held[1])):
                    return False
                db.execute("DELETE FROM consumed WHERE reference=?", (held[0],))
            db.execute(
                "INSERT INTO consumed VALUES (?,?,?,?,?,?)",
                (record["reference"], *key, text),
            )
            db.execute("COMMIT")
        return True

    def _applied(self, reference, record):
        """Does the router hold this evidence? A failure to ask refuses the caller."""
        claim = f"{reference}:{record['outcome_sha256']}"
        if record["stage"] == "closure":
            return self.router.commitment(record["task"])["verified_evidence"] == claim
        return any(
            report["evidence"] == claim
            and report["disposition"] in ("applied", "accepted")
            for report in self.router.show(record["task"])["reports"]
        )

    def find(self, expected):
        """The claim for an unexpired record matching every field of `expected`,
        else None. Checks only: nothing is reserved."""
        try:
            names = sorted(os.listdir(self.system.evidence_dir))
        except OSError:
            return None
        for name in names:
            if not name.endswith(".json"):
                continue
            claim = f"{name[:-5]}:{expected['outcome_sha256']}"
            try:
                if _same(self._record(claim), expected):
                    return claim
            except Exception:
                continue
        return None

    def approve(self, context, summary):
        """Only the summary the consumed closure record names, while it lasts."""
        try:
            with self._db() as db:
                row = db.execute(
                    "SELECT record FROM consumed WHERE stage='closure' AND task=?"
                    " AND attempt=0 AND revision=?",
                    (context["task"], context["revision"]),
                ).fetchone()
            record = json.loads(row[0])
            return (
                _same(
                    record,
                    {
                        "agent": context["agent"],
                        "generation": context["generation"],
                        "summary_sha256": hashlib.sha256(summary.encode()).hexdigest(),
                    },
                )
                and self.clock() < record["expires"]
            )
        except Exception:
            return False
