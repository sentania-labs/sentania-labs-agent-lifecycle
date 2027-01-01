"""Local operator interface. All output is JSON."""

import argparse
import json
import os
import sys
import time

from . import config
from .herdr import HcCore
from .manager import ACTIONS, ATTENTION, Manager, UsageError
from .state import StateError, Store

OK, NEEDS_ATTENTION, BAD_INPUT, CORE_DOWN = 0, 1, 2, 3
# Directly under the home directory: ~/.local and ~/.local/state are often
# group-writable, which the state checks rightly refuse.
DEFAULT_STATE_DIR = "~/.agent-lifecycle"


def parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default="~/.config/agent-lifecycle/agents.yaml")
    common.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    common.add_argument("--hc", default="hc", help="path to the Herdr Core CLI")
    common.add_argument("--dry-run", action="store_true", help="plan only, write nothing")

    top = argparse.ArgumentParser(prog="agent-lifecycle")
    commands = top.add_subparsers(dest="command", required=True)
    names = ("validate", "status", "reconcile", "start", "stop", "release", "migrate", "run")
    for name in names:
        sub = commands.add_parser(name, parents=[common])
        if name == "migrate":
            sub.add_argument("old")
            sub.add_argument("new")
            sub.add_argument("--approve", action="store_true", required=True)
        if name in ("start", "stop", "release"):
            sub.add_argument("role")
        if name == "release":
            sub.add_argument("--confirm-terminated", action="store_true", required=True)
        if name == "start":
            sub.add_argument("--new-conversation", action="store_true")
        if name == "run":
            sub.add_argument("--interval", type=float, default=15.0)
    return top


def emit(value, stream=None):
    print(json.dumps(value, sort_keys=True), file=stream or sys.stdout, flush=True)


def exit_code(result):
    conditions = {entry["condition"] for entry in result["roles"].values()}
    if "core-down" in conditions:
        return CORE_DOWN
    return NEEDS_ATTENTION if conditions & ATTENTION else OK


def status(roles, store):
    state = store.load()
    report = {}
    for name in [*roles, *(n for n in state["roles"] if n not in roles)]:
        record = state["roles"].get(name, {})
        condition = record.get("condition")
        report[name] = {
            "configured": name in roles,
            "enabled": name in roles and roles[name].enabled,
            "owns_instance": record.get("launch") is not None,
            "manual_stop": record.get("manual_stop", False),
            "condition": condition,
            "action": ACTIONS.get(condition),
            "detail": record.get("detail"),
            "address": record.get("address"),
            "failures": record.get("failures", 0),
            "next_retry_at": record.get("next_retry_at", 0),
            "observed_at": record.get("updated_at", 0),
        }
    return {"core_down": state["core_down"], "roles": report, "events": state["events"][-20:]}


def main(argv=None):
    options = parser().parse_args(argv)
    try:
        roles = config.load(os.path.expanduser(options.config))
        if options.command == "validate":
            emit({"valid": True, "roles": sorted(roles)})
            return OK
        store = Store(os.path.expanduser(options.state_dir))
        if options.command == "status":
            emit(status(roles, store))
            return OK
        # release also accepts a role that only exists in saved state.
        if options.command in ("start", "stop") and options.role not in roles:
            emit({"error": "unknown role"}, sys.stderr)
            return BAD_INPUT
        manager = Manager(roles, store, HcCore(options.hc), dry_run=options.dry_run)
        if options.command == "run":
            return run(manager, options.interval)
        if options.command == "start":
            result = manager.start(options.role, options.new_conversation)
        elif options.command == "stop":
            result = manager.stop(options.role)
        elif options.command == "release":
            result = manager.release(options.role)
        elif options.command == "migrate":
            result = manager.migrate(options.old, options.new)
        else:
            result = manager.reconcile()
        emit(result)
        return exit_code(result)
    except (config.ConfigError, StateError, UsageError) as error:
        emit({"error": str(error)}, sys.stderr)
        return BAD_INPUT
    except OSError as error:
        emit({"error": f"system error: {error.strerror}"}, sys.stderr)
        return BAD_INPUT


def run(manager, interval):
    """Reconcile now and then forever. Prints only transitions."""
    if not 1 <= interval <= 3600:
        emit({"error": "interval must be between 1 and 3600 seconds"}, sys.stderr)
        return BAD_INPUT
    while True:
        result = manager.reconcile()
        for event in result["events"]:
            emit(event)
        if manager.dry_run:
            emit(result)
            return exit_code(result)
        time.sleep(interval)
