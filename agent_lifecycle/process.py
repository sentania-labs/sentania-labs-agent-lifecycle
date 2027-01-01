"""Local process identity, from /proc, and process-bound termination by pidfd.

A process is identified by (boot id, pid, start time), which is never reused.
This assumes the manager runs on the same host and in the same pid namespace as
the agents Core starts.
"""

import os
import signal
from dataclasses import dataclass


class Unsupported(Exception):
    """This system cannot signal a process without racing pid reuse."""


@dataclass(frozen=True)
class Info:
    start: int
    uid: int
    argv: tuple


class Processes:
    def boot_id(self):
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as handle:
            value = handle.read().strip()
        if not value:
            raise OSError("empty boot id")
        return value

    def inspect(self, pid):
        """Return the running process, None if there is none, or raise OSError."""
        try:
            with open(f"/proc/{pid}/stat", "rb") as handle:
                # The command name may hold spaces and parentheses.
                fields = handle.read().rsplit(b")", 1)[1].split()
            with open(f"/proc/{pid}/cmdline", "rb") as handle:
                argv = handle.read().split(b"\0")
            uid = os.stat(f"/proc/{pid}").st_uid
        except (FileNotFoundError, ProcessLookupError):
            return None
        if fields[0] in (b"Z", b"X"):
            return None
        while argv and not argv[-1]:
            argv.pop()
        return Info(
            start=int(fields[19]),
            uid=uid,
            argv=tuple(a.decode("utf-8", "surrogateescape") for a in argv),
        )

    def credential_uid(self, pid, uid):
        """The uid SCM_CREDENTIALS must report for `pid` bound as `uid`."""
        return uid

    def alive(self, identity):
        """True, False, or None when it cannot be determined."""
        try:
            if identity["boot"] != self.boot_id():
                return False
            info = self.inspect(identity["pid"])
        except (OSError, ValueError, IndexError):
            return None
        return info is not None and info.start == identity["start"]

    def terminate(self, identity):
        """Send SIGTERM to exactly this process. Never escalates to SIGKILL."""
        if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            raise Unsupported
        try:
            handle = os.pidfd_open(identity["pid"])
        except ProcessLookupError:
            return
        try:
            # The pidfd is opened first: if the identity still matches now, the
            # descriptor refers to that process and no later one.
            state = self.alive(identity)
            if state is None:
                raise Unsupported
            if state:
                signal.pidfd_send_signal(handle, signal.SIGTERM)
        except ProcessLookupError:
            pass
        finally:
            os.close(handle)
