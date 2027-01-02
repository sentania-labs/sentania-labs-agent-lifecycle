"""Offline checks for the pinned paired routing snapshot.

Positive: the checked-in snapshot matches the reviewed revision and digests.
Negative: missing, extra, altered, symlinked or rehashed snapshots are refused.
"""
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PAIRED = REPO / "ci" / "paired"
COMMIT = "cb3e09feee713e5ad3ffffccd3f9e90fb15bbbd8"
EXPECTED = {
    "__init__.py": "0162ee1a2f611e7aa388afe7da8e3a9cdfe0f5b3ce09dc975c06209276b47941",
    "__main__.py": "13a1a5b340cdcfc1902b62be90e508c7c71886000d5bf087e7854aadf09fb35e",
    "bindings.py": "b3830a17dd496b8e4a0f49238ab6f140be8a02b4b9698b6cd1c231a40e09ed91",
    "cli.py": "f26c403ac8dcb4f1eba23112243fcf689be085b477d54ffec440a26336293614",
    "commitments.py": "f626b33bb5848a42d8cccbc170856fb0cc73cda172aaa5735571fdf6dcd023f0",
    "store.py": "751781587c16dbee1b0ae85e727d2f3b187ec45fb6e84a9e8215b7968c4fa08c",
}


def load_verify():
    path = PAIRED / "verify.py"
    spec = importlib.util.spec_from_file_location("paired_snapshot_verify", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VERIFY = load_verify()


class SnapshotTest(unittest.TestCase):
    def copy(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "paired"
        shutil.copytree(PAIRED, root)
        return root

    def rejects(self, root, pattern):
        with self.assertRaisesRegex(VERIFY.SnapshotError, pattern):
            VERIFY.verify(root)

    def test_checked_in_snapshot_is_exact_and_pinned(self):
        self.assertEqual(VERIFY.SOURCE_REVISION, COMMIT)
        self.assertEqual(VERIFY.MODULES, EXPECTED)
        self.assertEqual((PAIRED / "REVISION").read_bytes(), (COMMIT + "\n").encode())
        self.assertEqual(VERIFY.verify(PAIRED), len(EXPECTED))
        files = sorted(path.name for path in (PAIRED / "routing").iterdir())
        self.assertEqual(files, sorted(EXPECTED))
        for name, digest in EXPECTED.items():
            path = PAIRED / "routing" / name
            self.assertTrue(path.is_file())
            self.assertFalse(path.is_symlink())
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)

    def test_each_missing_module_is_rejected(self):
        for name in EXPECTED:
            with self.subTest(name=name):
                root = self.copy()
                (root / "routing" / name).unlink()
                self.rejects(root, "missing routing module")

    def test_each_altered_module_is_rejected(self):
        for name in EXPECTED:
            with self.subTest(name=name):
                root = self.copy()
                path = root / "routing" / name
                path.write_bytes(path.read_bytes() + b"\n# altered\n")
                self.rejects(root, "altered routing module")

    def test_extra_module_file_or_directory_is_rejected(self):
        for relative, message in (
            ("routing/extra.py", "unexpected file in routing snapshot"),
            ("routing/nested/extra.py", "unexpected directory in routing snapshot"),
        ):
            with self.subTest(relative=relative):
                root = self.copy()
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("# extra\n")
                self.rejects(root, message)

    def test_symlinks_are_rejected(self):
        root = self.copy()
        (root / "routing" / "extra.py").symlink_to("store.py")
        self.rejects(root, "unexpected symlink in routing snapshot")

    def test_cache_directory_is_rejected(self):
        root = self.copy()
        cache = root / "routing" / "__pycache__"
        cache.mkdir()
        (cache / "store.cpython-312.pyc").write_bytes(b"")
        self.rejects(root, "unexpected directory in routing snapshot")

    def test_cache_symlink_is_rejected(self):
        root = self.copy()
        target = root / "cache-target"
        target.mkdir()
        (root / "routing" / "__pycache__").symlink_to(target)
        self.rejects(root, "unexpected symlink in routing snapshot")

    def test_fifo_replacing_module_is_rejected_before_hashing(self):
        root = self.copy()
        path = root / "routing" / "store.py"
        path.unlink()
        os.mkfifo(path)
        self.rejects(root, "unexpected non-regular entry in routing snapshot")

    def test_altered_missing_or_extra_digest_lines_are_rejected(self):
        root = self.copy()
        sums = root / "SHA256SUMS"
        lines = sums.read_text().splitlines(keepends=True)
        first_digest = EXPECTED["__init__.py"]
        sums.write_text(
            "".join(
                line.replace(first_digest, "0" * 64, 1) if index == 0 else line
                for index, line in enumerate(lines)
            )
        )
        self.rejects(root, "digest pin mismatch in SHA256SUMS")

        root = self.copy()
        sums = root / "SHA256SUMS"
        lines = sums.read_text().splitlines(keepends=True)
        sums.write_text("".join(lines[1:]))
        self.rejects(root, "missing SHA256SUMS entry")

        root = self.copy()
        sums = root / "SHA256SUMS"
        lines = sums.read_text().splitlines(keepends=True)
        sums.write_text("".join(lines + lines[:1]))
        self.rejects(root, "duplicate path in SHA256SUMS")

        root = self.copy()
        sums = root / "SHA256SUMS"
        sums.write_text(
            sums.read_text()
            + f"{'0' * 64}  ci/paired/routing/extra.py\n"
        )
        self.rejects(root, "unexpected path in SHA256SUMS")

        root = self.copy()
        sums = root / "SHA256SUMS"
        lines = sums.read_text().splitlines(keepends=True)
        sums.write_text("".join(reversed(lines)))
        self.rejects(root, "not in the pinned canonical form")

    def test_missing_or_changed_revision_is_rejected(self):
        root = self.copy()
        (root / "REVISION").unlink()
        self.rejects(root, "missing REVISION pin")

        root = self.copy()
        (root / "REVISION").write_text("0" * 40 + "\n")
        self.rejects(root, "REVISION does not match the pinned source revision")

    def test_cli_returns_zero_for_snapshot_and_nonzero_for_tampered_copy(self):
        verify = PAIRED / "verify.py"
        good = subprocess.run(
            [sys.executable, "-B", str(verify), "--root", str(PAIRED)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn(COMMIT, good.stdout)

        root = self.copy()
        with open(root / "routing" / "store.py", "ab") as handle:
            handle.write(b"\n# altered\n")
        bad = subprocess.run(
            [sys.executable, "-B", str(verify), "--root", str(root)],
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("altered routing module", bad.stderr)


if __name__ == "__main__":
    unittest.main()
