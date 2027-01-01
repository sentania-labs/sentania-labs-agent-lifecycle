"""Verify the paired routing snapshot against its pinned revision and digests.

This is offline and uses only the repository bytes. SHA256SUMS paths are
relative to the repository root, so these two checks are equivalent:

    python3 -B ci/paired/verify.py
    sha256sum --check --strict ci/paired/SHA256SUMS
"""
import argparse
import hashlib
import re
import stat
import sys
from pathlib import Path

SOURCE_REVISION = "e9a0a433a44fe25b4547dafc542dab53a1103ba6"
MODULES = {
    "__init__.py": "0162ee1a2f611e7aa388afe7da8e3a9cdfe0f5b3ce09dc975c06209276b47941",
    "__main__.py": "13a1a5b340cdcfc1902b62be90e508c7c71886000d5bf087e7854aadf09fb35e",
    "bindings.py": "b3830a17dd496b8e4a0f49238ab6f140be8a02b4b9698b6cd1c231a40e09ed91",
    "cli.py": "f26c403ac8dcb4f1eba23112243fcf689be085b477d54ffec440a26336293614",
    "commitments.py": "84e557ee5349e8da900a56d63db1646a526e750c3749257721d3ca4f8d5cfb29",
    "store.py": "751781587c16dbee1b0ae85e727d2f3b187ec45fb6e84a9e8215b7968c4fa08c",
}
SUMS_PREFIX = "ci/paired/routing/"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class SnapshotError(Exception):
    pass


def verify(root=None):
    """Check REVISION, the exact six module bytes, and SHA256SUMS."""
    base = Path(root).resolve() if root is not None else Path(__file__).resolve().parent

    revision = base / "REVISION"
    if revision.is_symlink() or not revision.is_file():
        raise SnapshotError("missing REVISION pin")
    if revision.read_bytes() != (SOURCE_REVISION + "\n").encode("ascii"):
        raise SnapshotError("REVISION does not match the pinned source revision")

    routing = base / "routing"
    if routing.is_symlink() or not routing.is_dir():
        raise SnapshotError("missing routing snapshot directory")

    found = {}
    for path in sorted(routing.rglob("*")):
        relative = path.relative_to(routing)
        if path.is_symlink():
            raise SnapshotError(f"unexpected symlink in routing snapshot: {relative.as_posix()}")
        if path.is_dir():
            raise SnapshotError(
                f"unexpected directory in routing snapshot: {relative.as_posix()}"
            )
        if len(relative.parts) != 1 or path.name not in MODULES:
            raise SnapshotError(f"unexpected file in routing snapshot: {relative.as_posix()}")
        if not stat.S_ISREG(path.lstat().st_mode):
            raise SnapshotError(
                f"unexpected non-regular entry in routing snapshot: {relative.as_posix()}"
            )
        found[path.name] = path

    missing = sorted(set(MODULES) - set(found))
    if missing:
        raise SnapshotError("missing routing module(s): " + ", ".join(missing))
    for name, expected in MODULES.items():
        actual = hashlib.sha256(found[name].read_bytes()).hexdigest()
        if actual != expected:
            raise SnapshotError(f"altered routing module: {name} (sha256 {actual})")

    sums = base / "SHA256SUMS"
    if sums.is_symlink() or not sums.is_file():
        raise SnapshotError("missing SHA256SUMS")
    try:
        raw = sums.read_bytes()
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise SnapshotError("SHA256SUMS is not ASCII") from exc
    if not text.endswith("\n"):
        raise SnapshotError("SHA256SUMS does not end with a newline")

    expected_paths = {
        f"{SUMS_PREFIX}{name}": digest for name, digest in MODULES.items()
    }
    seen = set()
    for number, line in enumerate(text.splitlines(), 1):
        digest, separator, relative = line.partition("  ")
        if not separator or not HEX64.fullmatch(digest) or not relative:
            raise SnapshotError(f"malformed SHA256SUMS line {number}")
        if relative not in expected_paths:
            raise SnapshotError(f"unexpected path in SHA256SUMS: {relative}")
        if relative in seen:
            raise SnapshotError(f"duplicate path in SHA256SUMS: {relative}")
        if digest != expected_paths[relative]:
            raise SnapshotError(f"digest pin mismatch in SHA256SUMS: {relative}")
        seen.add(relative)
    missing_sums = sorted(set(expected_paths) - seen)
    if missing_sums:
        raise SnapshotError("missing SHA256SUMS entry: " + ", ".join(missing_sums))

    canonical = "".join(
        f"{MODULES[name]}  {SUMS_PREFIX}{name}\n" for name in sorted(MODULES)
    ).encode("ascii")
    if raw != canonical:
        raise SnapshotError("SHA256SUMS is not in the pinned canonical form")
    return len(MODULES)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="directory holding routing/, REVISION and SHA256SUMS")
    options = parser.parse_args(argv)
    try:
        count = verify(options.root)
    except SnapshotError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {count} routing modules match commit {SOURCE_REVISION}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
