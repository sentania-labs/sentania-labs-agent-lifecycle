"""Run a receiver package.py against a produced archive.

Set RECEIVER_DIR to the reviewed worker/agents directory. Without it, an offline
fixture with the same contract runs, so ordinary CI never skips this check. The
proposed table entries are applied in memory only; the receiver on disk is not
modified.
"""
import io
import os
import unittest
from pathlib import Path

import package_release as release

from .test_release import TAG, Fixture

RECEIVER = os.environ.get("RECEIVER_DIR")
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "receiver"


class ReceiverCompatTest(Fixture):
    def load(self):
        space = {}
        directory = Path(RECEIVER) if RECEIVER else FIXTURE
        path = directory / "package.py"
        exec(compile(path.read_bytes(), str(path), "exec"), space)
        return space

    def unpack(self, space):
        data = self.build().read_bytes()
        return space["unpack"](io.BytesIO(data), TAG, self.commit, release.COMPONENT)

    def propose(self, space):
        space["MODULES"][release.COMPONENT] = set(release.SOURCES)
        space["DEPENDENCIES"][release.COMPONENT] = (
            release.REQUIREMENT, f"wheels/{release.WHEEL_NAME}", release.WHEEL_HASH)

    def test_proposed_entries_accept_the_archive(self):
        space = self.load()
        self.propose(space)
        files = self.unpack(space)
        self.assertEqual(set(files), set(release.SOURCES) | {
            "requirements.txt", "manifest.json", f"wheels/{release.WHEEL_NAME}"})

    def test_unmodified_receiver_refuses(self):
        space = self.load()
        if space["MODULES"][release.COMPONENT] == set(release.SOURCES):
            return  # an updated receiver accepts; the offline fixture covers refusal
        with self.assertRaises(ValueError):
            self.unpack(space)


if __name__ == "__main__":
    unittest.main()
