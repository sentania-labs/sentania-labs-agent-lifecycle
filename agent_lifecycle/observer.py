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
EXACT = 2**53  # integers below this survive a float metric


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
    if type(sequence) is not int or not 0 <= sequence < EXACT:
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
        self.process = None  # the last probe
        self.validated = None  # [instance, generation, sequence, success seconds]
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
            validated = data.get("validated")
            if validated is not None:
                instance, *numbers = validated
                if not (
                    isinstance(instance, str)
                    and len(numbers) == 3
                    and all(type(n) is int and 0 <= n < EXACT for n in numbers)
                ):
                    raise ValueError("validated")
                self.validated = validated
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
                    "validated": self.validated,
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
        process = self.process = self.probe()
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
                    self._validate(record, wall)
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


    def _validate(self, record, wall):
        """Remember the progress just accepted. A new instance gets a higher generation.

        Seeding from the clock keeps it rising even if the observer's history is lost.
        """
        previous = self.validated
        if previous and previous[0] == record[0]:
            generation = previous[1]
        else:
            floor = previous[1] + 1 if previous else 0
            generation = max(floor, int(wall.timestamp()))
        success = int(self.progressed.timestamp())
        self.validated = [record[0], generation, record[1], success]

    def export(self, sample, path, gid=None):
        """Numeric metrics for the sample just checked, replaced atomically.

        The file is 0600, or 0640 when `gid` names a reader group. The group must
        already be inherited from a setgid directory: it is checked, never set.

        live is 1 running, 0 confirmed exit, -1 identity unknown. -1 also marks a
        value that has never been validated. The monitor must age
        observer_timestamp against its own clock to see a frozen exporter.
        """
        age = sample["sweep_age"]
        _, generation, sequence, success = self.validated or (None, -1, -1, -1)
        values = {
            "live": -1 if self.process is None else int(self.process[0] == "running"),
            "valid": int(sample["status"] in ("healthy", "stale")),
            "observer_timestamp_seconds": _time(sample["observed_utc"]).timestamp(),
            "sweep_age_seconds": -1 if age is None else age,
            "generation": generation,
            "sequence": sequence,
            "last_success_timestamp_seconds": success,
        }
        text = "".join(f"agent_supervisor_{k} {v}\n" for k, v in values.items())
        temporary = f"{path}.{uuid.uuid4().hex}.tmp"
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                if gid is not None:  # checked first: no other group may ever read it
                    if os.fstat(handle.fileno()).st_gid != gid:
                        raise OSError("the feed group was not inherited")
                    os.fchmod(handle.fileno(), 0o640)
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            os.unlink(temporary)
            raise


def evaluate(sample, now_utc):
    """Judge a sample from outside: a frozen observer is unknown, not healthy."""
    try:
        age = (_time(now_utc) - _time(sample["observed_utc"])).total_seconds()
        status = sample["status"]
    except (KeyError, TypeError, ValueError, AttributeError):
        return "unknown"
    return status if -FUTURE_SKEW <= age < STALE_AFTER else "unknown"
