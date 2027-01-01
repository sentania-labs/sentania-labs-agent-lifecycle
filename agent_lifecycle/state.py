"""Private durable state: one JSON file and one lock, in a trusted directory.

Every path is opened one component at a time without following links, and every
state file is reached through the held directory descriptor. The whole document
is validated before anyone acts on any part of it.
"""

import contextlib
import fcntl
import json
import math
import os
import re
import stat
import uuid

from .adapters import ADAPTERS

VERSION = 3
ROLE_NAME = re.compile(r"[a-z][a-z0-9-]{0,39}\Z")


class StateError(Exception):
    """State is unsafe or unreadable. Never reset it: that would forget manual stops."""


def empty():
    return {"version": VERSION, "core_down": False, "roles": {}, "events": []}


# Validation


def _text(value):
    return isinstance(value, str)


def _flag(value):
    return type(value) is bool


def _count(value):
    return type(value) is int and value >= 0


def _time(value):
    return type(value) in (int, float) and math.isfinite(value)


def _optional(check):
    return lambda value: value is None or check(value)


def _shape(fields):
    def check(value):
        return (
            isinstance(value, dict)
            and set(value) == set(fields)
            and all(fields[key](value[key]) for key in fields)
        )

    return check


# The identity a manual stop was issued against.
_BOUND = _shape({"space": _text, "tab": _text, "cwd": _text, "harness": _text})
_PROCESS = _shape({"boot": _text, "pid": lambda v: _count(v) and v > 0, "start": _count})
_LAUNCH = _shape(
    {
        "token": _text,
        "harness": lambda v: _text(v) and v in ADAPTERS,
        "conversation": _optional(_text),
        "resume": _flag,
        "launched_at": _time,
        "verified_at": _optional(_time),
        "boot": _text,
        "space": _text,
        "tab": _text,
        "address": _optional(_text),
        "process": _optional(_PROCESS),
    }
)
_RECORD = _shape(
    {
        "manual_stop": _flag,
        "failures": _count,
        "next_retry_at": _time,
        "launch": _optional(_LAUNCH),
        "conversation": _optional(_shape({"id": _text, "harness": _text, "cwd": _text})),
        "condition": _optional(_text),
        "detail": _optional(_text),
        "address": _optional(_text),
        "bound": _optional(_BOUND),
        "updated_at": _time,
    }
)
_EVENT_FIELDS = {
    "at": _time,
    "role": _optional(_text),
    "kind": _text,
    "action": _text,
    "address": _text,
    "detail": _text,
    "failures": _count,
}


def _event(value):
    return (
        isinstance(value, dict)
        and {"at", "role", "kind"} <= set(value) <= set(_EVENT_FIELDS)
        and all(_EVENT_FIELDS[key](value[key]) for key in value)
    )


def validate(data):
    valid = (
        _shape(
            {
                "version": lambda v: type(v) is int and v == VERSION,
                "core_down": _flag,
                "roles": lambda v: isinstance(v, dict),
                "events": lambda v: isinstance(v, list) and all(map(_event, v)),
            }
        )(data)
        and all(ROLE_NAME.match(name) and _RECORD(r) for name, r in data["roles"].items())
    )
    if valid:
        tokens = [r["launch"]["token"] for r in data["roles"].values() if r["launch"]]
        valid = len(tokens) == len(set(tokens))
    if not valid:
        raise StateError("state is corrupt or from another version; nothing was changed")


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("repeated key")
    return result


def _reject_constant(_):
    raise ValueError("non-finite number")


# Files


def _identity(info):
    return info.st_dev, info.st_ino


class Store:
    def __init__(self, directory):
        self.directory = os.path.abspath(directory)
        self.path = os.path.join(self.directory, "state.json")
        self._held = None

    def _open_directory(self, create):
        """Walk from the root, refusing links and ancestors others can rewrite."""
        parts = [part for part in self.directory.split("/") if part]
        if not parts:
            raise StateError("the state directory may not be the filesystem root")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        walked = "/"
        try:
            fd = os.open("/", flags)
        except OSError as error:
            raise StateError(f"cannot open /: {error.strerror}") from None
        try:
            for index, part in enumerate(parts):
                walked = os.path.join(walked, part)
                try:
                    child = os.open(part, flags, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        os.close(fd)
                        return None
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, 0o700, dir_fd=fd)
                    child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
                info = os.fstat(fd)
                if index == len(parts) - 1:
                    if info.st_uid != os.getuid() or info.st_mode & 0o077:
                        raise StateError(f"{walked} must be owned by you and private")
                elif info.st_uid not in (0, os.getuid()) or (
                    info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
                ):
                    raise StateError(f"{walked} can be rewritten by other users")
        except OSError as error:
            os.close(fd)
            raise StateError(f"cannot open {walked} safely: {error.strerror}") from None
        except StateError:
            os.close(fd)
            raise
        return fd

    def _open_file(self, directory, name, flags):
        # O_NONBLOCK keeps a planted FIFO from hanging the open.
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
        info = os.fstat(fd)
        if not (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and not info.st_mode & 0o077
            and info.st_nlink == 1
        ):
            os.close(fd)
            raise StateError(f"{name} must be a private regular file owned by you")
        return fd

    @contextlib.contextmanager
    def lock(self):
        """Exclusive across processes; serializes every operation that writes.

        The directory is locked as well as the lock file, so replacing the file
        cannot give two holders two different inodes.
        """
        directory = self._open_directory(create=True)
        lock = None
        try:
            try:
                fcntl.flock(directory, fcntl.LOCK_EX)
                lock = self._open_file(directory, "lock", os.O_CREAT | os.O_RDWR)
                fcntl.flock(lock, fcntl.LOCK_EX)
            except OSError as error:
                raise StateError(f"cannot lock state: {error.strerror}") from None
            self._held = (directory, lock)
            self.assert_held()
            yield
        finally:
            self._held = None
            if lock is not None:
                os.close(lock)
            os.close(directory)

    def assert_held(self):
        """Fail if the paths no longer lead to what is locked."""
        if not self._held:
            raise StateError("state is not locked")
        directory, lock = self._held
        current = self._open_directory(create=False)
        if current is None:
            raise StateError("state directory disappeared")
        try:
            same = _identity(os.fstat(current)) == _identity(os.fstat(directory))
            named = os.stat("lock", dir_fd=current, follow_symlinks=False)
            same = same and _identity(named) == _identity(os.fstat(lock))
        except OSError:
            same = False
        finally:
            os.close(current)
        if not same:
            raise StateError("state directory or lock was replaced")

    def load(self):
        data = self.read_document("state.json")
        if data is None:
            return empty()
        validate(data)
        return data

    def read_document(self, name):
        """The parsed private JSON file, or None if it does not exist."""
        directory = self._open_directory(create=False)
        if directory is None:
            return None
        try:
            try:
                fd = self._open_file(directory, name, os.O_RDONLY)
            except FileNotFoundError:
                return None
            with os.fdopen(fd, encoding="utf-8") as handle:
                return json.load(
                    handle, object_pairs_hook=_unique, parse_constant=_reject_constant
                )
        except (OSError, ValueError, RecursionError):
            raise StateError(f"cannot read {os.path.join(self.directory, name)}") from None
        finally:
            os.close(directory)

    def save(self, data):
        validate(data)
        self.write_document("state.json", data)

    def write_document(self, name, data):
        self.assert_held()
        directory = self._held[0]
        temporary = f"{name}.{uuid.uuid4().hex}.tmp"
        try:
            fd = os.open(
                temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    os.fchmod(handle.fileno(), 0o600)
                    json.dump(data, handle, indent=1, sort_keys=True, allow_nan=False)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
                os.fsync(directory)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temporary, dir_fd=directory)
        except OSError as error:
            raise StateError(f"cannot write state: {error.strerror}") from None
