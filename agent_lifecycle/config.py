"""Strict YAML role map."""

import os
import re
from dataclasses import dataclass

import yaml

from .adapters import ADAPTERS
from .state import ROLE_NAME

FIELDS = (
    "harness",
    "cwd",
    "model",
    "sandbox",
    "approval",
    "space",
    "tab",
    "enabled",
    "resume",
)
OPTIONAL = ("conversation",)
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}\Z")
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
SANDBOXES = ("unsandboxed", "workspace-write")
# Policy by role, applied whatever harness the role names.
REQUIRED_SANDBOX = {"slacker": "workspace-write", "slack-responder": "workspace-write"}
REQUIRED_APPROVAL = {"slack-responder": "never"}
APPROVALS = ("on-request", "never")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Role:
    name: str
    harness: str
    cwd: str
    model: str
    sandbox: str
    approval: str
    space: str
    tab: str
    enabled: bool
    resume: str
    conversation: object = None


class _StrictLoader(yaml.SafeLoader):
    pass


def _mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        line = key_node.start_mark.line + 1
        if not isinstance(key, str):
            raise ConfigError(f"line {line}: keys must be plain strings")
        if key in result:
            raise ConfigError(f"line {line}: duplicate key")
        result[key] = loader.construct_object(value_node, deep=True)
    return result


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            document = yaml.load(handle, Loader=_StrictLoader)
    except OSError as error:
        raise ConfigError(f"cannot read configuration: {error.strerror}") from None
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        # The parser's message quotes file content, so report only the position.
        mark = getattr(error, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        raise ConfigError(f"invalid YAML{where}") from None
    return parse(document)


def parse(document):
    if not isinstance(document, dict) or set(document) != {"version", "roles"}:
        raise ConfigError("top level must contain exactly: version, roles")
    if type(document["version"]) is not int or document["version"] != 1:
        raise ConfigError("version must be 1")
    entries = document["roles"]
    if not isinstance(entries, dict) or not entries:
        raise ConfigError("roles must be a non-empty mapping")
    roles = {name: _role(name, entry) for name, entry in entries.items()}
    seats = {}
    for role in roles.values():
        other = seats.setdefault((role.space.lower(), role.tab.lower()), role.name)
        if other != role.name:
            raise ConfigError(f"roles {other} and {role.name} share a space and tab")
    pins = [role.conversation for role in roles.values() if role.conversation]
    if len(pins) != len(set(pins)):
        raise ConfigError("two roles pin the same conversation")
    return roles


def _role(name, entry):
    if not ROLE_NAME.match(name):
        raise ConfigError("role names must be lowercase letters, digits and hyphens")

    def fail(message):
        raise ConfigError(f"role {name}: {message}")

    if not isinstance(entry, dict):
        fail("must be a mapping")
    unknown = set(entry) - set(FIELDS) - set(OPTIONAL)
    if unknown:
        fail("unknown field: " + ", ".join(sorted(unknown)))
    if set(FIELDS) - set(entry):
        fail("missing field: " + ", ".join(sorted(set(FIELDS) - set(entry))))
    if type(entry["enabled"]) is not bool:
        fail("enabled must be true or false")
    for field in FIELDS:
        if field != "enabled" and not isinstance(entry[field], str):
            fail(f"{field} must be a string")
    for field in ("model", "space", "tab"):
        if not TOKEN.match(entry[field]):
            fail(f"{field} has unsupported characters")
    adapter = ADAPTERS.get(entry["harness"])
    if adapter is None:
        fail("unknown harness")
    if entry["sandbox"] not in SANDBOXES:
        fail("unknown sandbox profile")
    required = REQUIRED_SANDBOX.get(name)
    if required and entry["sandbox"] != required:
        fail(f"this role is restricted to sandbox {required}")
    if entry["sandbox"] not in adapter.sandboxes:
        fail(f"harness {adapter.name} does not support sandbox {entry['sandbox']}")
    approval = entry["approval"]
    if approval not in APPROVALS:
        fail("unknown approval policy")
    if REQUIRED_APPROVAL.get(name, approval) != approval:
        fail(f"this role is restricted to approval {REQUIRED_APPROVAL[name]}")
    if approval not in adapter.approvals:
        fail(f"harness {adapter.name} does not support approval {approval}")
    # Unattended and unsandboxed together is never allowed.
    if approval == "never" and entry["sandbox"] != "workspace-write":
        fail("approval never requires sandbox workspace-write")
    if entry["resume"] not in ("fresh", "resume"):
        fail("resume must be fresh or resume")
    if entry["resume"] not in adapter.resume_policies:
        fail(f"harness {adapter.name} does not support resume: {entry['resume']}")
    pin = entry.get("conversation")
    pinnable = adapter.name == "codex" and entry["resume"] == "resume"
    if pinnable and not (isinstance(pin, str) and UUID.match(pin)):
        fail("codex resume needs conversation: a pinned lowercase session UUID")
    if not pinnable and "conversation" in entry:
        fail("conversation is only for harness codex with resume: resume")
    _directory(entry["cwd"], fail)
    return Role(name=name, conversation=pin, **{field: entry[field] for field in FIELDS})


def _directory(path, fail):
    if "\0" in path or not os.path.isabs(path) or os.path.normpath(path) != path:
        fail("cwd must be a normalized absolute path")
    if path.startswith("//") or path == "/":
        fail("cwd may not be the filesystem root")
    if not os.path.isdir(path):
        fail("cwd is not an existing directory")
    if os.path.realpath(path) != path:
        fail("cwd may not traverse symbolic links")
