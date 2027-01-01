"""Offline receiver-contract fixture for ordinary CI.

The real receiver checkout is optional (RECEIVER_DIR). This fixture exposes the
same MODULES, DEPENDENCIES and unpack interface so the compatibility test still
runs and refuses an unmodified receiver when that checkout is absent.
"""
import hashlib
import json
import tarfile

MODULES = {"agent-lifecycle": set()}
DEPENDENCIES = {}


def unpack(stream, tag, commit, component):
    prefix = f"{component}-{tag}/"
    files = {}
    with tarfile.open(fileobj=stream, mode="r:gz") as archive:
        for member in archive:
            if member.isdir():
                continue
            if not member.isreg() or not member.name.startswith(prefix):
                raise ValueError("unexpected archive entry")
            relative = member.name[len(prefix):]
            if relative in files:
                raise ValueError("duplicate archive entry")
            files[relative] = archive.extractfile(member).read()

    if "manifest.json" not in files:
        raise ValueError("missing manifest")
    manifest = json.loads(files["manifest.json"])
    if (manifest.get("name"), manifest.get("version"), manifest.get("commit")) != (
        component,
        tag,
        commit,
    ):
        raise ValueError("manifest identity")
    entries = manifest.get("files")
    if not isinstance(entries, list):
        raise ValueError("invalid manifest files")
    recorded = {}
    for entry in entries:
        path = entry.get("path")
        if not isinstance(path, str) or path in recorded:
            raise ValueError("invalid manifest entry")
        recorded[path] = (entry.get("size"), entry.get("sha256"))
    if set(recorded) != set(files) - {"manifest.json"}:
        raise ValueError("manifest inventory")
    for path, (size, digest) in recorded.items():
        data = files[path]
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("manifest digest")

    if component not in MODULES or component not in DEPENDENCIES:
        raise ValueError("unknown component")
    requirement, wheel_path, wheel_hash = DEPENDENCIES[component]
    expected = set(MODULES[component]) | {"requirements.txt", wheel_path}
    if set(files) != expected | {"manifest.json"}:
        raise ValueError("module list or dependencies differ")
    if files["requirements.txt"] != (
        f"{requirement} --hash=sha256:{wheel_hash}\n".encode()
    ):
        raise ValueError("requirements mismatch")
    if hashlib.sha256(files[wheel_path]).hexdigest() != wheel_hash:
        raise ValueError("wheel mismatch")
    return files
