"""Client for Herdr Core's `hc` CLI.

Core's answers are untrusted. A record that is malformed or incomplete, or an
inventory that disagrees with itself, fails the whole pass: it is never read as
a terminal being absent. Screen content is never requested, and hc's own output
is never copied into an error message.

There is deliberately no kill here: `hc kill` takes only an address, which
another terminal may occupy by the time it runs.
"""

import json
import os
import re
import subprocess
from dataclasses import dataclass

NOT_FOUND = 3
ADDRESS = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}/)?[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


class CoreUnavailable(Exception):
    """Herdr Core could not be queried, or answered in an unexpected shape."""


class _NotExecuted(CoreUnavailable):
    pass


class CoreError(Exception):
    """A change was requested and its outcome is unknown."""


class NotStarted(CoreError):
    """The request never reached Core, so nothing was created."""


@dataclass(frozen=True)
class Terminal:
    address: str
    state: str
    labels: dict
    pid: object = None
    argv: tuple = ()
    cwd: object = None
    app: object = None
    status: object = None


def _require(condition):
    if not condition:
        raise CoreUnavailable("unexpected terminal record from hc")


def _optional_text(value):
    return value is None or isinstance(value, str)


def _address(value):
    return isinstance(value, str) and ADDRESS.match(value) is not None


def parse_terminal(data):
    _require(isinstance(data, dict))
    address, state, labels = data.get("address"), data.get("state"), data.get("labels")
    _require(_address(address) and state in ("live", "finished"))
    _require(isinstance(labels, dict) and all(isinstance(v, str) for v in labels.values()))
    if state == "finished":
        return Terminal(address=address, state=state, labels=dict(labels))

    _require("foreground" in data)
    foreground, status = data["foreground"], data.get("status")
    _require(foreground is None or isinstance(foreground, dict))
    _require(status is None or isinstance(status, dict))
    status = status or {}
    _require(_optional_text(status.get("app")) and _optional_text(status.get("state")))
    pid, argv, cwd = None, [], None
    if foreground is not None:
        _require({"pid", "argv", "cwd"} <= set(foreground))
        pid, argv, cwd = foreground["pid"], foreground["argv"], foreground["cwd"]
        _require(type(pid) is int and pid > 0 and _optional_text(cwd))
        _require(isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv))
    return Terminal(
        address=address,
        state=state,
        labels=dict(labels),
        pid=pid,
        argv=tuple(argv),
        cwd=cwd,
        app=status.get("app"),
        status=status.get("state"),
    )


class HcCore:
    def __init__(self, executable="hc", timeout=30):
        self.executable = executable
        self.timeout = timeout

    def _call(self, *args):
        env = dict(os.environ)
        # A launched agent must not become a child of whatever terminal we run in.
        env.pop("HC_TERMINAL_ID", None)
        try:
            return subprocess.run(
                [self.executable, *args],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except (FileNotFoundError, PermissionError) as error:
            raise _NotExecuted(f"hc {args[0]}: {type(error).__name__}") from None
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CoreUnavailable(f"hc {args[0]}: {type(error).__name__}") from None

    def _json(self, result, verb):
        try:
            return json.loads(result.stdout)
        except ValueError:
            raise CoreUnavailable(f"hc {verb}: output is not JSON") from None

    def get(self, address):
        result = self._call("get", address)
        if result.returncode == NOT_FOUND:
            return None
        if result.returncode != 0:
            raise CoreUnavailable(f"hc get: exit {result.returncode}")
        terminal = parse_terminal(self._json(result, "get"))
        if terminal.address != address:
            raise CoreUnavailable("hc get: answered for a different address")
        return terminal

    def terminals(self):
        """Every terminal Core knows of, finished ones included."""
        result = self._call("ls", "--all")
        if result.returncode != 0:
            raise CoreUnavailable(f"hc ls: exit {result.returncode}")
        listing = self._json(result, "ls")
        if isinstance(listing, dict):
            keys = set(listing)
            if keys == {"terminals", "hidden_finished"}:
                # Only checked: a count names no instance, so it ends nothing.
                count = listing["hidden_finished"]
                if type(count) is int and count >= 0:
                    listing = listing["terminals"]
            elif keys == {"terminals"}:
                listing = listing["terminals"]
        if not isinstance(listing, list):
            raise CoreUnavailable("hc ls: unexpected shape")
        addresses = [e.get("address") if isinstance(e, dict) else None for e in listing]
        if not all(_address(a) for a in addresses) or len(set(addresses)) != len(addresses):
            raise CoreUnavailable("hc ls: malformed or repeated address")
        found = [self.get(address) for address in addresses]
        if None in found:
            raise CoreUnavailable("hc ls: a listed terminal could not be read")
        return found

    def run(self, name, cwd, labels, argv):
        args = ["run", "--bg", "--outlive-parent", "--name", name]
        for key, value in labels.items():
            args += ["--label", f"{key}={value}"]
        args += ["--cwd", cwd, "--", *argv]
        try:
            result = self._call(*args)
            if result.returncode != 0:
                raise CoreError(f"hc run: exit {result.returncode}")
            reply = self._json(result, "run")
        except _NotExecuted as error:
            raise NotStarted(str(error)) from None
        except CoreUnavailable as error:
            raise CoreError(str(error)) from None
        address = reply.get("address") if isinstance(reply, dict) else None
        if not _address(address):
            raise CoreError("hc run: no address returned")
        return address
