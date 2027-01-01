"""Independent judge of the supervisor's progress record.

Age starts at the progress record's own time, then runs on a monotonic clock.
It is persisted, so neither an observer nor a service restart grants new grace;
downtime is counted by wall clock. Only a fresh, advancing record from a running
process closes an open incident.
"""

import datetime
import json
import os
import stat
import uuid

STALE_AFTER = 60.0  # two missed 30-second ticks
FUTURE_SKEW = 5.0
FIELDS = {"schema_version", "instance_id", "sequence", "last_success_utc"}


def _time(text):
    value = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("time without zone")
    return value


def _read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("not a private file")
        return json.loads(handle.read(4096))


def _record(data):
    """(instance, sequence, time) from a well formed record."""
    if not isinstance(data, dict) or set(data) != FIELDS:
        raise ValueError("fields")
    instance, sequence = data["instance_id"], data["sequence"]
    if data["schema_version"] != 1 or not isinstance(instance, str):
        raise ValueError("schema")
    if type(sequence) is not int or sequence < 0:
        raise ValueError("sequence")
    return instance, sequence, _time(data["last_success_utc"])


class Observer:
    def __init__(self, record_path, state_path, monotonic, utc, probe):
        self.record_path = record_path
        self.state_path = state_path
        self.monotonic = monotonic
        self.utc = utc
        self.probe = probe
        self.born = monotonic()
        self.start = None
        self.seen = None  # this observer's own baseline
        self.demonstrated = False  # has this observer seen an advance itself
        self.incident_open, self.last, self.progressed, since = self._load()
        wall = _time(utc())
        # When observation first began: the deadline before any progress.
        self.since = since or wall
        self.born -= max(0.0, (wall - self.since).total_seconds())
        self.progress = None  # monotonic equivalent of self.progressed
        if self.progressed:
            elapsed = (wall - self.progressed).total_seconds()
            self.progress = monotonic() - max(0.0, elapsed)

    def _load(self):
        try:
            data = _read_private(self.state_path)
            last = data["last"]
            if last is not None:
                last = (last[0], last[1], _time(last[2]))
            progressed = data["progress"] and _time(data["progress"])
            return bool(data["incident_open"]), last, progressed, _time(data["since"])
        except FileNotFoundError:
            return False, None, None, None
        except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
            return True, None, None, None  # unreadable history must not look healthy

    def _save(self):
        last = self.last and [self.last[0], self.last[1], self.last[2].isoformat()]
        temporary = f"{self.state_path}.{uuid.uuid4().hex}.tmp"
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            progressed = self.progressed and self.progressed.isoformat()
            json.dump(
                {
                    "incident_open": self.incident_open,
                    "last": last,
                    "progress": progressed,
                    "since": self.since.isoformat(),
                },
                handle,
            )
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.state_path)

    def _replayed(self, record):
        if not self.last or record == self.last:
            return False
        if record[0] != self.last[0]:
            return record[2] <= self.last[2]
        return record[1] <= self.last[1] or record[2] < self.last[2]

    def check(self):
        now, stamp = self.monotonic(), self.utc()
        wall = _time(stamp)
        process = self.probe()
        problem, advanced = None, False
        if process is None:
            problem = "unknown"
        elif process[0] != "running":
            problem = "unhealthy"
            self.seen, self.demonstrated = None, False
        else:
            if self.start is not None and process[1] != self.start:
                self.seen, self.demonstrated = None, False
            self.start = process[1]
            try:
                record = _record(_read_private(self.record_path))
            except (OSError, ValueError, TypeError, AttributeError, RecursionError):
                record = None
            if (
                record is None
                or self._replayed(record)
                or (record[2] - wall).total_seconds() > FUTURE_SKEW
            ):
                problem = "unknown"
            else:
                if (
                    self.seen
                    and record != self.seen
                    and record[0] == self.seen[0]
                    and (wall - record[2]).total_seconds() < STALE_AFTER
                ):
                    advanced = self.demonstrated = True
                    # Time spent reaching us is already part of the age.
                    self.progressed = min(record[2], wall)
                    self.progress = now - (wall - self.progressed).total_seconds()
                self.seen = self.last = record

        age = None if self.progress is None else now - self.progress
        if problem:
            status = problem
        elif age is None or not self.demonstrated:
            status = "unknown"
        elif age >= STALE_AFTER:
            status = "stale"
        else:
            status = "healthy"
        if status == "healthy" and self.incident_open and not advanced:
            status = "unknown"

        notify = None
        if status == "healthy":
            if self.incident_open:
                self.incident_open, notify = False, "recovery"
        elif not self.incident_open and (
            problem or (now - self.born if age is None else age) >= STALE_AFTER
        ):
            self.incident_open, notify = True, "alert"
        self._save()
        return {
            "status": status,
            "notify": notify,
            "incident_open": self.incident_open,
            "sweep_age": age,
            "observed_utc": stamp,
        }


def evaluate(sample, now_utc):
    """Judge a sample from outside: a frozen observer is unknown, not healthy."""
    try:
        age = (_time(now_utc) - _time(sample["observed_utc"])).total_seconds()
        status = sample["status"]
    except (KeyError, TypeError, ValueError, AttributeError):
        return "unknown"
    return status if -FUTURE_SKEW <= age < STALE_AFTER else "unknown"
