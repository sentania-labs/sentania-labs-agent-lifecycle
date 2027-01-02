"""Producer fixtures. The wheel is synthetic here; tests/verify_offline.sh uses the real one."""
import gzip
import hashlib
import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import package_release as release

from . import release_check
from .release_fixtures import REPO, commit, repository

TAG = "v0.1.0"
WHEEL_BYTES = b"synthetic wheel, not installable\n"


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        patch = mock.patch.object(release, "WHEEL_HASH", hashlib.sha256(WHEEL_BYTES).hexdigest())
        patch.start()
        self.addCleanup(patch.stop)
        self.source = self.temp / "source"
        repository(self.source)
        lock = f"{release.REQUIREMENT} --hash=sha256:{release.WHEEL_HASH}\n"
        (self.source / release.LOCK_SOURCE).write_text(lock)
        self.commit = commit(self.source)
        self.wheels = self.temp / "wheels"
        self.wheels.mkdir()
        (self.wheels / release.WHEEL_NAME).write_bytes(WHEEL_BYTES)

    def build(self, out="out"):
        return release.build(self.source, TAG, self.commit, self.wheels, self.temp / out)

    def check(self, data, **pins):
        pins = {"tag": TAG, "commit": self.commit,
                "digest": hashlib.sha256(data).hexdigest(), "source": self.source, **pins}
        return release_check.check(data, **pins)

    def rejects(self, reason, data, **pins):
        with self.assertRaisesRegex(release_check.Rejected, reason):
            self.check(data, **pins)


class ProducerTest(Fixture):
    def test_repeat_builds_are_identical_and_verify(self):
        first = self.build("a")
        os.utime(self.source / release.SOURCES[0], (1, 1))
        # Uncommitted edits must not reach the archive.
        (self.source / release.SOURCES[0]).write_text("dirty\n")
        old = os.umask(0o077)
        try:
            second = self.build("b")
        finally:
            os.umask(old)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        digest = hashlib.sha256(first.read_bytes()).hexdigest()
        self.assertEqual(Path(f"{first}.sha256").read_bytes(),
                         f"{digest}  {first.name}\n".encode())
        self.assertEqual(len(self.check(first.read_bytes())), len(release.SOURCES) + 3)

    def test_ustar_headers(self):
        data = gzip.decompress(self.build().read_bytes())
        self.assertEqual(data[257:265], b"ustar\x0000")
        self.assertEqual(self.build().read_bytes()[4:8], bytes(4))

    def test_wrong_wheel_and_extra_wheel(self):
        (self.wheels / release.WHEEL_NAME).write_bytes(b"other")
        with self.assertRaisesRegex(release.ReleaseError, "wheel bytes"):
            self.build()
        (self.wheels / "extra.whl").write_bytes(b"")
        with self.assertRaisesRegex(release.ReleaseError, "exactly the locked"):
            self.build()

    def test_unlisted_module_and_symlink(self):
        (self.source / "agent_lifecycle/new.py").write_text("")
        self.commit = commit(self.source)
        with self.assertRaisesRegex(release.ReleaseError, "allowlist"):
            self.build()
        (self.source / "agent_lifecycle/new.py").unlink()
        (self.source / "agent_lifecycle/cli.py").unlink()
        (self.source / "agent_lifecycle/cli.py").symlink_to("config.py")
        self.commit = commit(self.source)
        with self.assertRaisesRegex(release.ReleaseError, "regular file"):
            self.build()

    def test_allowlist_matches_the_real_package(self):
        # The fixtures copy only listed files, so they cannot notice a stale list.
        found = {p.relative_to(REPO).as_posix() for p in (REPO / release.PACKAGE).rglob("*.py")}
        self.assertEqual(found, set(release.SOURCES))
        self.assertEqual(len(found), 22)

    def test_each_missing_module(self):
        for name in release.SOURCES:
            with self.subTest(name):
                target = self.source / name
                original = target.read_bytes()
                target.unlink()
                self.commit = commit(self.source)
                with self.assertRaisesRegex(release.ReleaseError, f"allowlist: {name}"):
                    self.build()
                target.write_bytes(original)

    def test_nested_extra_module(self):
        extra = self.source / "agent_lifecycle/nested/extra.py"
        extra.parent.mkdir()
        extra.write_text("")
        self.commit = commit(self.source)
        with self.assertRaisesRegex(release.ReleaseError, "allowlist"):
            self.build()

    def test_bad_version_and_commit(self):
        for tag, ref in (("0.1.0", self.commit), ("v01.0.0", self.commit), (TAG, "HEAD")):
            with self.assertRaises(release.ReleaseError):
                release.build(self.source, tag, ref, self.wheels, self.temp / "bad")


class RejectionTest(Fixture):
    def test_altered_payload_and_stale_pins(self):
        data = self.build().read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        self.rejects("digest pin", data + b"x", digest=digest)
        self.rejects("digest pin", data, digest="0" * 64)
        self.rejects("unexpected entry", data, tag="v0.0.9")
        self.rejects("invalid manifest", data, commit="0" * 40)

    def test_missing_extra_and_altered_modules(self):
        # Each forgery has a consistent manifest and digest pin.
        files = release.collect(self.source, self.commit, self.wheels)

        def forge(members):
            return release.archive(members, TAG, self.commit)

        self.check(forge(files))
        self.rejects("unexpected entry", forge({**files, "agent_lifecycle/extra.py": b""}))
        for name in release.SOURCES:
            with self.subTest(name):
                self.rejects("incomplete archive",
                             forge({k: v for k, v in files.items() if k != name}))
                self.rejects(f"source mismatch: {name}",
                             forge({**files, name: files[name] + b"# altered\n"}))

    def test_incorrect_source_bytes(self):
        data = self.build().read_bytes()
        (self.source / "agent_lifecycle/cli.py").write_text("changed\n")
        changed = commit(self.source)
        # Rewrite the manifest commit so only the source comparison can object.
        files = release.collect(self.source, self.commit, self.wheels)
        forged = release.archive(files, TAG, changed)
        self.rejects("source mismatch", forged, commit=changed)
        self.check(data)

    def test_invalid_manifests(self):
        good = self.build().read_bytes()
        for replacement in (b"{", b"{}\n"):
            out = io.BytesIO()
            with tarfile.open(fileobj=io.BytesIO(good), mode="r:gz") as old, \
                    tarfile.open(fileobj=out, mode="w:gz", format=tarfile.USTAR_FORMAT) as new:
                for item in old:
                    body = old.extractfile(item).read() if item.isreg() else None
                    if item.name.endswith("/manifest.json"):
                        body = replacement
                        item.size = len(body)
                    new.addfile(item, None if body is None else io.BytesIO(body))
            self.rejects("invalid manifest", out.getvalue())


if __name__ == "__main__":
    unittest.main()
