"""Build the deterministic lifecycle release archive from Git blobs.

Shipped bytes come from the named commit, never from the working tree.
"""
import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

COMPONENT = "agent-lifecycle"
PACKAGE = "agent_lifecycle"
SOURCES = tuple(f"{PACKAGE}/{name}.py" for name in (
    "__init__", "__main__", "adapters", "bridge_link", "cli", "config", "evidence", "herdr",
    "issuer", "launcher", "manager", "observer", "process", "role", "routing_broker", "run",
    "runtime", "service", "state", "supervision", "tools", "wake"))
LOCK_SOURCE = "requirements-release.lock"
REQUIREMENT = "PyYAML==6.0.3"
WHEEL_NAME = ("pyyaml-6.0.3-cp314-cp314-"
              "manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl")
WHEEL_HASH = "c458b6d084f9b935061bc36216e8a69a7e293a2f1e68bf956dcd9e6cbcd143f5"
VERSION = re.compile(r"v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
COMMIT = re.compile(r"[0-9a-f]{40}")


class ReleaseError(Exception):
    pass


def git(source, *args):
    done = subprocess.run(["git", "--no-replace-objects", "-C", str(source), *args],
                          capture_output=True)
    if done.returncode:
        raise ReleaseError(f"git {args[0]} failed")
    return done.stdout


def blob(source, commit, path):
    entry = git(source, "ls-tree", commit, "--", path)
    if not entry.startswith((b"100644 blob ", b"100755 blob ")):
        raise ReleaseError(f"not a regular file at commit: {path}")
    return git(source, "cat-file", "blob", f"{commit}:{path}")


def collect(source, commit, wheels):
    tracked = git(source, "ls-tree", "-r", "--name-only", commit, "--", PACKAGE + "/")
    modules = {line for line in tracked.decode().splitlines() if line.endswith(".py")}
    if modules != set(SOURCES):
        raise ReleaseError("modules differ from the allowlist: "
                           + ", ".join(sorted(modules ^ set(SOURCES))))
    files = {path: blob(source, commit, path) for path in SOURCES}
    lock = f"{REQUIREMENT} --hash=sha256:{WHEEL_HASH}\n".encode()
    if blob(source, commit, LOCK_SOURCE) != lock:
        raise ReleaseError("requirements lock is not the reviewed line")
    files["requirements.txt"] = lock
    wheels = Path(wheels)
    if [p.name for p in wheels.iterdir()] != [WHEEL_NAME]:
        raise ReleaseError("wheel directory must hold exactly the locked wheel")
    wheel = (wheels / WHEEL_NAME).read_bytes()
    if hashlib.sha256(wheel).hexdigest() != WHEEL_HASH:
        raise ReleaseError("wheel bytes do not match the lock")
    files[f"wheels/{WHEEL_NAME}"] = wheel
    return files


def archive(files, version, commit):
    entries = [{"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
               for path, data in sorted(files.items())]
    manifest = dict(name=COMPONENT, version=version, commit=commit, files=entries)
    members = dict(files)
    members["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    root = f"{COMPONENT}-{version}"
    dirs = {root} | {f"{root}/{path.split('/')[0]}" for path in members if "/" in path}
    everything = {name: None for name in dirs}
    everything.update({f"{root}/{path}": data for path, data in members.items()})
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in sorted(everything.items()):
                # TarInfo defaults to uid/gid 0, empty owner names and mtime 0.
                info = tarfile.TarInfo(name)
                if data is None:
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(info)
                else:
                    info.mode, info.size = 0o644, len(data)
                    tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def build(source, version, commit, wheels, out):
    if not VERSION.fullmatch(version) or not COMMIT.fullmatch(commit):
        raise ReleaseError("version must be vX.Y.Z and commit a full object id")
    data = archive(collect(source, commit, wheels), version, commit)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{COMPONENT}-{version}.tar.gz"
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (out / (path.name + ".sha256")).write_bytes(f"{digest}  {path.name}\n".encode())
    return path


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--version", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--wheels", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--source", default=str(Path(__file__).resolve().parent))
    options = p.parse_args(argv)
    try:
        print(build(options.source, options.version, options.commit, options.wheels, options.out))
    except (ReleaseError, OSError) as error:
        print(f"release refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
