"""The evidence issuer, with root and the reviewer's uid simulated."""

import contextlib
import fcntl
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from agent_lifecycle import issuer as issuer_module
from agent_lifecycle import runtime
from agent_lifecycle.evidence import observe, pilot_outcome, review_digest
from agent_lifecycle.issuer import Issuer, approve, select
from agent_lifecycle.service import listen

from .test_runtime import UID, Fixture

REVIEWER = UID + 3
OUTCOME = pilot_outcome("ops", 1, 3, "slack:Ev1")
RECEIPT = hashlib.sha256(b"Completed and verified.").hexdigest()
ARTIFACT = b"disposable artifact"
ARTIFACT_SHA = hashlib.sha256(ARTIFACT).hexdigest()


def sources(fixture):
    """The three protected directories, with root ownership simulated."""
    for attribute, name, mode in (
        ("task_dir", "tasks", 0o755),
        ("target_dir", "targets", 0o755),
        ("authorization_dir", "authorizations", 0o700),
    ):
        path = fixture.mkdir(name, mode)
        setattr(fixture.system, attribute, path)
        fixture.system.root_owned.add(path)


def protected(fixture, path, data):
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    with open(path, "wb") as handle:
        handle.write(data)
    os.chmod(path, 0o444)
    fixture.system.root_owned.add(path)
    return path


def task_path(fixture, binding):
    return os.path.join(fixture.system.task_dir, review_digest(binding) + ".json")


def target_path(fixture):
    return os.path.join(fixture.system.target_dir, "artifact.bin")


def grant_path(fixture, binding):
    return os.path.join(
        fixture.system.authorization_dir, review_digest(binding) + ".json"
    )


def protect(fixture, binding, /, **changes):
    """The independent manager's record of `binding`, and the actual target."""
    if not os.path.lexists(target_path(fixture)):
        protected(fixture, target_path(fixture), ARTIFACT)
    task = {
        "version": 1,
        "kind": "artifact-sha256",
        "binding": binding,
        "artifact": "artifact.bin",
        "expected_sha256": ARTIFACT_SHA,
        "not_before": 0,
        "expires": 10**12,
        **changes,
    }
    data = json.dumps(task).encode()
    os.chmod(protected(fixture, grant_path(fixture, binding), data), 0o400)
    return protected(fixture, task_path(fixture, binding), data)


LOCK_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@contextlib.contextmanager
def writer_lock(fixture):
    """SYNTHETIC: the deployed grant writer's lock. The writer is not here."""
    fd = os.open(fixture.system.authorization_dir, LOCK_FLAGS)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def withdraw_grant(fixture, binding):
    """SYNTHETIC withdrawal: the permanent zero-byte tombstone."""
    path = grant_path(fixture, binding)
    with writer_lock(fixture):
        os.close(os.open(path + ".new", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400))
        os.replace(path + ".new", path)


def install_grant(fixture, binding, data):
    """SYNTHETIC install: atomic, and it replaces nothing. The deployed writer uses
    renameat2 RENAME_NOREPLACE; only the refusal to replace is modelled here."""
    path = grant_path(fixture, binding)
    with writer_lock(fixture):
        protected(fixture, path + ".new", data)
        try:
            os.link(path + ".new", path)
        finally:
            os.unlink(path + ".new")


class IssuerTest(Fixture):
    def setUp(self):
        super().setUp()
        self.system.evidence_dir = self.mkdir("evidence", 0o755)
        self.system.root_owned.add(self.system.evidence_dir)
        sources(self)
        self.peer_uid = REVIEWER
        self.system.peer = lambda connection: (1, self.peer_uid)
        feed = self.mkdir("review", 0o750)
        os.chown(feed, -1, self.gid)
        os.chmod(feed, 0o2750)
        self.review = {
            "uid": REVIEWER,
            "gid": self.gid,
            "dir": feed,
            "socket": os.path.join(self.root, "issuer.sock"),
            "ttl": 600,
        }
        # A stand-in broker: each pause of the issuer is one of its beats.
        self.instance, self.sequence, self.advancing = "first", 0, True
        self.published_sha, self.waited = None, 0.0
        self.issuer = Issuer(
            self.manifest(),
            SimpleNamespace(review=self.review),
            self.system,
            lambda: self.now,
            lambda: self.waited,
            self.pause,
        )

    def pause(self):
        self.waited += 1
        if self.advancing and self.published_sha:
            self.beat()

    def beat(self):
        self.sequence += 1
        progress = {
            "version": 1,
            "instance": self.instance,
            "sequence": self.sequence,
            "reviews_sha256": self.published_sha,
        }
        self.write(
            os.path.join("review", "reviews-progress.json"),
            json.dumps(progress),
            0o640,
        )

    def binding(self, **changes):
        return {
            "version": 1,
            "stage": "work",
            "role": "ops",
            "agent": "slacker",
            "generation": 1,
            "task": 1,
            "attempt": 3,
            "revision": 5,
            "outcome_sha256": OUTCOME,
            "origin": "slack:Ev1",
            "authority": ["change"],
            "worker_attempt": None,
            "summary_sha256": None,
            **changes,
        }

    def closure(self, **changes):
        return self.binding(
            stage="closure",
            agent="lead",
            attempt=0,
            worker_attempt=3,
            summary_sha256=RECEIPT,
            **changes,
        )

    def issue(self, binding, uid=REVIEWER):
        if not os.path.exists(task_path(self, binding)):
            protect(self, binding)
        self.publish({review_digest(binding): binding})
        return self.issuer.issue(
            uid, review_digest(binding), binding, self.read(binding)
        )

    def read(self, binding):
        """What an honest client would send."""
        seen = observe(self.system, binding, self.now)
        return {k: seen[k] for k in issuer_module.SEEN}

    def as_reviewer(self):
        self.system.ids = (REVIEWER,) * 3
        self.system.gids = lambda: (self.gid,) * 3
        self.system.groups = lambda: [self.gid]

    def review_feed_path(self):
        return os.path.join(self.review["dir"], "reviews.json")

    def publish(self, waiting, status="completed"):
        entries = {d: {"binding": b, "status": status} for d, b in waiting.items()}
        self.write(os.path.join("review", "reviews.json"), json.dumps(entries), 0o640)
        self.published_sha = hashlib.sha256(json.dumps(entries).encode()).hexdigest()
        self.beat()

    def test_progress_must_advance_over_the_exact_publication(self):
        for binding in (self.binding(), self.closure()):
            digest, read = self.selected(binding)
            before = self.records()

            def issue():
                return self.issuer.issue(REVIEWER, digest, binding, read)

            def old_feed():  # published, with no progress at all
                os.unlink(os.path.join(self.review["dir"], "reviews-progress.json"))
                self.advancing = False

            def frozen():  # both files freshly written, and then nothing
                self.publish({digest: binding})
                self.advancing = False

            def replaced():  # other bytes than the progress names
                entry = {"binding": binding, "status": "completed"}
                self.write(
                    os.path.join("review", "reviews.json"),
                    json.dumps({digest: entry}, indent=1),
                    0o640,
                )

            def restarted():
                pause = self.issuer.pause

                def restart():
                    self.instance += "-again"
                    self.issuer.pause = pause
                    pause()

                self.issuer.pause = restart

            for change in (old_feed, frozen, replaced, restarted):
                with self.subTest(stage=binding["stage"], change=change.__name__):
                    self.advancing = True
                    self.publish({digest: binding})
                    change()
                    self.refused("stale-progress", issue)
                    self.assertEqual(self.records(), before)
            self.advancing = True
            self.publish({digest: binding})
            os.utime(self.review_feed_path(), (0, 0))  # old and unchanged, but truly followed
            issue()
            self.assertEqual(len(self.records()), len(before) + 1)

    def test_progress_is_required_again_by_the_final_guard(self):
        for binding in (self.binding(), self.closure()):
            digest, read = self.selected(binding)
            before = self.records()
            for change, value in (("advancing", False), ("instance", "second")):
                with self.subTest(stage=binding["stage"], change=change):
                    self.instance, self.advancing = "first", True
                    self.publish({digest: binding})

                    def then(*args, change=change, value=value):
                        setattr(self, change, value)  # after admission
                        return observe(*args)

                    with mock.patch.object(issuer_module, "observe", then):
                        self.refused(
                            "stale-progress",
                            lambda: self.issuer.issue(REVIEWER, digest, binding, read),
                        )
                    self.assertEqual(self.records(), before)
            self.instance, self.advancing = "first", True

    def test_a_withdrawn_or_substituted_authorization_is_refused(self):
        for binding in (self.binding(), self.closure()):
            digest, read = self.selected(binding)
            before = self.records()

            def issue():
                return self.issuer.issue(REVIEWER, digest, binding, read)

            def substitute(**changes):
                with open(task_path(self, binding), "rb") as handle:
                    grant = {**json.load(handle), **changes}
                protected(
                    self, grant_path(self, binding), json.dumps(grant).encode()
                )

            def withdraw():
                os.unlink(grant_path(self, binding))

            for change, reason in (
                (withdraw, "unauthorized"),
                (lambda: substitute(expected_sha256="0" * 64), "unauthorized"),
                (lambda: substitute(binding=self.binding(task=2)), "unauthorized"),
                (substitute, "source-changed"),  # equal, but another file
                (withdraw, "unauthorized"),
            ):
                for late in (False, True):
                    if change is substitute and not late:
                        continue  # only a swap during issuance can be seen
                    with self.subTest(stage=binding["stage"], reason=reason, late=late):
                        protect(self, binding)
                        current = self.read(binding)
                        read.update(current)
                        calls = []

                        def then(*args, change=change):
                            calls.append(None)
                            if len(calls) == 2:
                                change()
                            return observe(*args)

                        if late:
                            patch = mock.patch.object(issuer_module, "observe", then)
                        else:
                            change()
                            patch = contextlib.nullcontext()
                        with patch:
                            self.refused(reason, issue)
                        self.assertEqual(self.records(), before)
            protect(self, binding)
            read.update(self.read(binding))
            issue()
            issued = self.records()
            withdraw()  # while still published, with its task record
            self.refused("unauthorized", issue)
            self.assertEqual(self.records(), issued)

    def test_only_the_issuer_has_the_authorization(self):
        digest, read = self.selected(self.binding())
        path = grant_path(self, self.binding())
        directory = self.system.authorization_dir
        for spoil in (
            lambda: os.chmod(directory, 0o755),
            lambda: os.chmod(path, 0o640),
            lambda: self.system.root_owned.remove(path),
        ):
            protect(self, self.binding())
            read.update(self.read(self.binding()))
            spoil()
            self.refused(
                "unauthorized",
                lambda: self.issuer.issue(REVIEWER, digest, self.binding(), read),
            )
            os.chmod(directory, 0o700)
        self.assertEqual(self.records(), [])
        self.system.authorization_dir = os.path.join(self.root, "no-access")
        self.as_reviewer()  # whose reading never opens it
        select(self.review, digest, self.system, lambda: self.now)

    def before_the_lock(self, action):
        """Run `action` once the last progress wait is over, before the lock."""
        live, calls = self.issuer._live, []

        def waited(*args):
            sample = live(*args)
            calls.append(None)
            if len(calls) == 2:
                action()
            return sample

        return mock.patch.object(self.issuer, "_live", waited)

    def test_a_tombstone_that_wins_the_race_refuses_both_stages(self):
        for binding in (self.binding(), self.closure()):
            with self.subTest(stage=binding["stage"]):
                digest, read = self.selected(binding)
                before = self.records()

                def issue():
                    return self.issuer.issue(REVIEWER, digest, binding, read)

                with self.before_the_lock(lambda: withdraw_grant(self, binding)):
                    self.refused("unauthorized", issue)  # at the final reading
                self.assertEqual(os.path.getsize(grant_path(self, binding)), 0)
                self.refused("unauthorized", issue)  # and at admission
                self.assertEqual(self.records(), before)

    def test_issuance_that_wins_holds_the_writer_off_until_it_is_durable(self):
        for binding in (self.binding(), self.closure()):
            with self.subTest(stage=binding["stage"]):
                digest, read = self.selected(binding)
                replace, fsync, pause = os.replace, os.fsync, self.issuer.pause
                held = []

                def refused_writer(step):
                    with self.assertRaises(BlockingIOError):
                        withdraw_grant(self, binding)
                    held.append(step)

                def renaming(*args):
                    refused_writer("rename")
                    replace(*args)

                def syncing(fd):
                    if stat.S_ISDIR(os.fstat(fd).st_mode):
                        refused_writer("directory")
                    fsync(fd)

                def waiting():  # no progress wait happens under the lock
                    with writer_lock(self):
                        pass
                    pause()

                with mock.patch.object(os, "replace", renaming), mock.patch.object(
                    os, "fsync", syncing
                ), mock.patch.object(self.issuer, "pause", waiting):
                    reference = self.issuer.issue(REVIEWER, digest, binding, read)
                self.assertEqual(held, ["rename", "directory"])
                path = os.path.join(self.system.evidence_dir, reference + ".json")
                with open(path, "rb") as handle:
                    issued = handle.read()
                withdraw_grant(self, binding)  # which revokes nothing
                self.refused(
                    "unauthorized",
                    lambda: self.issuer.issue(REVIEWER, digest, binding, read),
                )
                with open(path, "rb") as handle:
                    self.assertEqual(handle.read(), issued)

    def test_a_held_lock_refuses_at_once_for_a_new_or_a_retried_approval(self):
        digest, read = self.selected(self.binding())

        def issue():
            return self.issuer.issue(REVIEWER, digest, self.binding(), read)

        with writer_lock(self):
            self.refused("authorization-busy", issue)
        self.assertEqual(self.records(), [])
        reference = issue()
        with writer_lock(self):
            self.refused("authorization-busy", issue)
        self.assertEqual(self.records(), [reference + ".json"])
        self.assertEqual(issue(), reference)

    def test_a_stale_writer_cannot_undo_a_tombstone(self):
        binding = self.binding()
        digest, read = self.selected(binding)
        with open(grant_path(self, binding), "rb") as handle:
            data = handle.read()
        withdraw_grant(self, binding)
        with self.assertRaises(FileExistsError):
            install_grant(self, binding, data)
        self.refused(
            "unauthorized",
            lambda: self.issuer.issue(REVIEWER, digest, binding, read),
        )
        self.assertEqual(self.records(), [])

    def test_the_locked_directory_must_be_the_protected_local_one(self):
        digest, read = self.selected(self.binding())
        directory = self.system.authorization_dir
        moved = os.path.join(self.root, "moved-authorizations")
        flock = fcntl.flock

        def issue():
            return self.issuer.issue(REVIEWER, digest, self.binding(), read)

        def replaced(fd, operation):
            flock(fd, operation)
            os.rename(directory, moved)
            os.mkdir(directory, 0o700)
            os.chmod(directory, 0o700)

        with mock.patch.object(issuer_module.fcntl, "flock", replaced):
            self.refused("unauthorized", issue)
        os.rmdir(directory)
        os.rename(moved, directory)
        with mock.patch.object(self.system, "filesystem", lambda fd: "nfs4"):
            self.refused("unauthorized", issue)
        self.assertEqual(self.records(), [])
        issue()

    def test_the_filesystem_type_comes_from_the_kernel(self):
        fd = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.assertEqual(runtime.System().filesystem(fd), "proc")

    def test_a_killed_writer_leaves_no_lock(self):
        digest, read = self.selected(self.binding())
        code = (
            "import fcntl, os, sys, time\n"
            "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX)\n"
            "print('held', flush=True)\n"
            "time.sleep(60)\n"
        )
        child = subprocess.Popen(
            [sys.executable, "-I", "-c", code, self.system.authorization_dir],
            stdout=subprocess.PIPE,
        )
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        self.assertEqual(child.stdout.readline(), b"held\n")

        def issue():
            return self.issuer.issue(REVIEWER, digest, self.binding(), read)

        self.refused("authorization-busy", issue)
        child.kill()
        child.wait()
        issue()
        self.assertEqual(len(self.records()), 1)

    def test_a_crash_around_the_rename_releases_the_lock(self):
        digest, read = self.selected(self.binding())

        def issue():
            return self.issuer.issue(REVIEWER, digest, self.binding(), read)

        with mock.patch.object(os, "replace", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, issue)
        self.assertEqual(self.records(), [])
        with writer_lock(self):
            pass
        with mock.patch.object(issuer_module, "_sync", side_effect=OSError):
            self.assertRaises(OSError, issue)  # renamed, and not answered
        (name,) = self.records()
        with writer_lock(self):
            pass
        with mock.patch.object(issuer_module, "_sync") as synced:
            self.assertEqual(issue() + ".json", name)
        synced.assert_called_once_with(self.system.evidence_dir)

    def test_expiry_is_checked_again_under_the_lock(self):
        for changes, reason in (
            ({}, "expired"),  # the record's own time ran out
            ({"expires": self.now + 5}, "stale-task"),
        ):
            with self.subTest(reason=reason):
                binding, started = self.binding(), self.now
                protect(self, binding, **changes)
                self.publish({review_digest(binding): binding})
                read = self.read(binding)

                def later():
                    self.now += 601

                with self.before_the_lock(later):
                    self.refused(
                        reason,
                        lambda: self.issuer.issue(
                            REVIEWER, review_digest(binding), binding, read
                        ),
                    )
                self.assertEqual(self.records(), [])
                self.now = started

    def selected(self, binding):
        """What the reviewer read while `binding` was published."""
        protect(self, binding)
        digest = review_digest(binding)
        self.publish({digest: binding})
        return digest, self.read(binding)

    def test_a_review_changed_after_selection_is_refused_at_both_stages(self):
        for binding, other in (
            (self.binding(), self.closure()),
            (self.closure(), self.binding()),
        ):
            digest, read = self.selected(binding)
            replaced = {**binding, "revision": 6}
            cases = (
                (lambda: self.publish({}), "stale-review"),
                (
                    lambda: self.publish({review_digest(replaced): replaced}),
                    "stale-review",
                ),
                (lambda: os.unlink(self.review_feed_path()), "stale-review"),
                (lambda: self.publish({digest: replaced}), "crossed-review"),
                (lambda: self.publish({digest: other}), "crossed-review"),
                (
                    lambda: self.publish({digest: binding}, "blocked"),
                    "crossed-review",
                ),
            )
            for number, (change, reason) in enumerate(cases):
                with self.subTest(stage=binding["stage"], number=number):
                    self.publish({digest: binding})
                    change()
                    self.refused(
                        reason,
                        lambda: self.issuer.issue(REVIEWER, digest, binding, read),
                    )
                    self.assertEqual(self.records(), [])

    def test_a_withdrawal_during_issuance_or_before_a_retry_is_refused(self):
        for binding in (self.binding(), self.closure()):
            with self.subTest(stage=binding["stage"]):
                digest, read = self.selected(binding)
                before = self.records()

                def issue():
                    return self.issuer.issue(REVIEWER, digest, binding, read)

                def withdrawing(*args):
                    seen = observe(*args)
                    self.publish({})
                    return seen

                with mock.patch.object(issuer_module, "observe", withdrawing):
                    self.refused("stale-review", issue)
                self.assertEqual(self.records(), before)
                self.publish({digest: binding})
                issue()
                issued = self.records()
                self.publish({})
                self.refused("stale-review", issue)
                self.assertEqual(self.records(), issued)

    def test_an_unsafe_review_feed_is_refused(self):
        digest, read = self.selected(self.binding())
        other = os.path.join(self.root, "other")

        def linked():
            os.rename(self.review_feed_path(), other)
            os.symlink(other, self.review_feed_path())

        spoilers = (
            lambda: os.chmod(self.review_feed_path(), 0o660),
            lambda: os.link(self.review_feed_path(), other),
            linked,
            lambda: os.chmod(self.review["dir"], 0o2770),
        )
        for number, spoil in enumerate(spoilers):
            with self.subTest(number=number):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(self.review_feed_path())
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(other)
                self.publish({digest: self.binding()})
                spoil()
                self.refused(
                    "unsafe-review",
                    lambda: self.issuer.issue(REVIEWER, digest, self.binding(), read),
                )
                self.assertEqual(self.records(), [])
                os.chmod(self.review["dir"], 0o2750)

    def approve(self, digest):
        return approve(self.review, digest, self.system, lambda: self.now)

    def test_a_closure_attests_the_fixed_receipt_only(self):
        for summary in (None, hashlib.sha256(b"Done, and more.").hexdigest()):
            binding = {**self.closure(), "summary_sha256": summary}
            self.refused("bad-binding", lambda: self.issue(binding))
        self.assertEqual(self.records(), [])
        self.issue(self.closure())
        self.assertEqual(len(self.records()), 1)

    def test_a_swapped_binding_does_not_answer_the_digest(self):
        chosen = review_digest(self.binding())
        swapped = self.binding(revision=6)
        self.refused(
            "wrong-digest",
            lambda: self.issuer.issue(REVIEWER, chosen, swapped, {}),
        )
        self.as_reviewer()
        self.publish({chosen: swapped})
        self.refused("wrong-digest", lambda: self.approve(chosen))
        self.publish({})
        self.refused("stale-review", lambda: self.approve(chosen))
        self.assertEqual(self.records(), [])

    def test_a_digest_alone_selects_and_issues_nothing(self):
        binding = self.binding()
        digest = review_digest(binding)
        self.as_reviewer()
        self.publish({digest: binding})
        self.refused("untrusted-task", lambda: self.approve(digest))
        self.refused(
            "untrusted-task",
            lambda: self.issuer.issue(REVIEWER, digest, binding, {}),
        )
        self.assertEqual(self.records(), [])

    def refused_at_selection_and_issuance(self, reason, binding):
        digest = review_digest(binding)
        self.as_reviewer()
        self.publish({digest: binding})
        self.refused(reason, lambda: self.approve(digest))
        self.refused(reason, lambda: self.issuer.issue(REVIEWER, digest, binding, {}))
        self.assertEqual(self.records(), [])

    def test_bad_task_records(self):
        binding = self.binding()
        cases = (
            ({"kind": "command"}, "unsupported-source"),
            ({"version": True}, "bad-task"),
            ({"artifact": "../artifact.bin"}, "bad-task"),
            ({"artifact": "absent"}, "untrusted-target"),
            ({"expected_sha256": "0" * 64}, "target-mismatch"),
            ({"binding": self.binding(attempt=4)}, "crossed-task"),
            ({"binding": self.binding(version=True)}, "crossed-task"),
            ({"expires": self.now}, "stale-task"),
            ({"not_before": self.now + 1}, "stale-task"),
            ({"extra": 1}, "bad-task"),
        )
        for changes, reason in cases:
            with self.subTest(changes=changes):
                protect(self, binding, **changes)
                self.refused_at_selection_and_issuance(reason, binding)

    def test_unsafe_sources(self):
        binding = self.binding()
        other = os.path.join(self.root, "other")

        def linked(path):
            os.rename(path, other)
            os.symlink(other, path)

        spoilers = (
            lambda path: os.chmod(path, 0o644),
            lambda path: os.link(path, other),
            linked,
            self.system.root_owned.remove,
            lambda path: os.chmod(os.path.dirname(path), 0o775),
        )
        for path, reason in (
            (task_path(self, binding), "untrusted-task"),
            (target_path(self), "untrusted-target"),
        ):
            for number, spoil in enumerate(spoilers):
                with self.subTest(reason=reason, number=number):
                    protected(self, target_path(self), ARTIFACT)
                    protect(self, binding)
                    spoil(path)
                    self.refused_at_selection_and_issuance(reason, binding)
                    os.chmod(os.path.dirname(path), 0o755)
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(other)

    def swapping(self):
        """observe, with the target replaced by an equal file after one reading."""
        calls = []

        def read(*args):
            seen = observe(*args)
            if not calls:
                os.rename(target_path(self), os.path.join(self.root, "moved"))
                protected(self, target_path(self), ARTIFACT)
            calls.append(None)
            return seen

        return mock.patch.object(issuer_module, "observe", read)

    def test_a_swap_between_readings_selects_and_issues_nothing(self):
        binding = self.binding()
        digest = review_digest(binding)
        protect(self, binding)
        with self.swapping():
            self.refused("source-changed", lambda: self.issue(binding))
        self.assertEqual(self.records(), [])
        self.as_reviewer()
        self.publish({digest: binding})
        with self.swapping(), mock.patch.object(socket.socket, "connect"):
            self.refused("source-changed", lambda: self.approve(digest))
        self.assertEqual(self.records(), [])

    def test_a_replacement_between_selection_and_issuance_is_refused(self):
        binding = self.binding()
        _, read = self.selected(binding)
        os.rename(target_path(self), os.path.join(self.root, "moved"))
        protected(self, target_path(self), ARTIFACT)  # the same content
        self.refused(
            "source-changed",
            lambda: self.issuer.issue(REVIEWER, review_digest(binding), binding, read),
        )
        self.assertEqual(self.records(), [])

    def test_a_changed_source_revokes_the_record_on_retry(self):
        binding = self.binding()
        self.issue(binding)
        protect(self, binding, expires=10**11)
        self.refused("source-changed", lambda: self.issue(binding))
        self.assertEqual(self.records(), [])

    def test_a_record_never_outlives_its_task_record(self):
        binding = self.binding()
        protect(self, binding, expires=self.now + 5)
        reference = self.issue(binding)
        path = os.path.join(self.system.evidence_dir, reference + ".json")
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["expires"], self.now + 5)

    def test_selection_needs_the_reviewers_ids_and_writes_nothing(self):
        binding = self.binding()
        digest = review_digest(binding)
        protect(self, binding)
        self.publish({digest: binding})

        def read():
            return select(self.review, digest, self.system, lambda: self.now)

        self.as_reviewer()
        self.assertEqual(read()[1]["observed_sha256"], ARTIFACT_SHA)
        self.assertEqual(self.records(), [])
        for name, value in (
            ("uids", (UID,) * 3),
            ("gids", (self.gid, self.gid, 0)),
            ("groups", [self.gid, 0]),
        ):
            with self.subTest(name), mock.patch.object(
                self.system, name, lambda value=value: value
            ):
                self.refused("not-the-reviewer", read)

    def records(self):
        return sorted(os.listdir(self.system.evidence_dir))

    def test_the_record_is_the_binding_and_a_retry_adds_nothing(self):
        reference = self.issue(self.binding())
        path = os.path.join(self.system.evidence_dir, reference + ".json")
        with open(path, encoding="utf-8") as handle:
            record = json.load(handle)
        with open(task_path(self, self.binding()), "rb") as handle:
            task = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(
            record,
            {
                **self.binding(),
                "reference": reference,
                "review_sha256": review_digest(self.binding()),
                "task_sha256": task,
                "expected_sha256": ARTIFACT_SHA,
                "observed_sha256": ARTIFACT_SHA,
                "issued": self.now,
                "expires": self.now + 600,
            },
        )
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        self.assertEqual(self.issue(self.binding()), reference)
        self.assertEqual(self.records(), [reference + ".json"])
        self.now += 601
        later = self.issue(self.binding())
        self.assertNotEqual(later, reference)
        self.assertEqual(self.records(), [later + ".json"])

    def test_only_the_reviewer(self):
        for uid in (UID, UID + 2, os.getuid(), 0):
            self.refused("not-the-reviewer", lambda: self.issue(self.binding(), uid))
        self.assertEqual(self.records(), [])

    def test_bad_bindings(self):
        closure = {"stage": "closure", "agent": "lead", "attempt": 0}
        cases = (
            {"agent": "lead"},  # a lead does not attest work
            {"agent": REVIEWER},
            {"role": "other"},
            {"stage": "review"},
            {"version": True},
            {"task": True},
            {"attempt": 0},
            {"outcome_sha256": "done"},
            {"outcome_sha256": hashlib.sha256(b"another outcome").hexdigest()},
            {"authority": []},
            {"summary_sha256": OUTCOME},
            {"reference": "ev-" + "a" * 32},
            {"expires": 10**12},
            closure,  # no worker attempt
            {**closure, "agent": "slacker", "worker_attempt": 3},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                binding = {**self.binding(), **changes}
                self.refused("bad-binding", lambda: self.issue(binding))
        self.assertEqual(self.records(), [])

    def test_it_must_be_root(self):
        self.refused("not-root", self.issuer.check)

    def test_it_needs_protected_sources_and_a_dedicated_reviewer(self):
        self.system.ids = (0, 0, 0)
        self.system.dedicated = lambda uid, gid: True
        self.review["gid"] = self.gid + 1
        self.issuer.check()
        for gid in (0, self.gid):  # root's, and the metrics reader's
            self.review["gid"] = gid
            self.refused("shared-reviewer", self.issuer.check)
        self.review["gid"] = self.gid + 1
        self.system.dedicated = lambda uid, gid: False
        self.refused("shared-reviewer", self.issuer.check)
        os.chmod(self.system.target_dir, 0o775)
        self.refused("unsafe-source", self.issuer.check)
        os.chmod(self.system.target_dir, 0o755)
        os.chmod(self.system.authorization_dir, 0o755)
        self.refused("unsafe-source", self.issuer.check)

    def test_a_dedicated_account_shares_no_group(self):
        def account(name, uid, gid):
            return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid)

        def group(gid, *members):
            return SimpleNamespace(gr_gid=gid, gr_mem=list(members))

        mine = account("reviewer", 64202, 64202)
        cases = (
            ([mine], [group(64202)], True),
            ([mine], [group(64202, "reviewer")], True),
            ([], [], False),
            ([account("reviewer", 64202, 5)], [], False),
            ([mine, account("alias", 64202, 64202)], [], False),
            ([mine, account("broker", 7, 64202)], [], False),
            ([mine], [group(64202, "broker")], False),
            ([mine], [group(5, "reviewer")], False),
        )
        for accounts, groups, expected in cases:
            with self.subTest(accounts=accounts, groups=groups), mock.patch.object(
                runtime.pwd, "getpwall", lambda: accounts
            ), mock.patch.object(runtime.grp, "getgrall", lambda: groups):
                self.assertIs(runtime.System().dedicated(64202, 64202), expected)

    def exchange(self, call):
        listener = listen(self.review["socket"])
        listener.settimeout(10)
        thread = threading.Thread(target=self.issuer.serve_once, args=(listener,))
        thread.start()
        try:
            return call()
        finally:
            thread.join(15)
            listener.close()
            os.unlink(self.review["socket"])

    def send(self, request):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(10)
            client.connect(self.review["socket"])
            client.sendall(json.dumps(request).encode() + b"\n")
            return client.recv(4096)

    def test_over_the_socket(self):
        chosen = review_digest(self.binding())
        protect(self, self.binding())
        self.publish({chosen: self.binding()})
        self.as_reviewer()
        answer = self.exchange(lambda: self.approve(chosen))
        self.assertTrue(answer["ok"], answer)
        other = self.binding(revision=6)
        digest_only = {"digest": review_digest(other), "binding": other}
        signed = {
            **digest_only,
            **dict.fromkeys(issuer_module.SEEN, ARTIFACT_SHA),
        }
        for request in (
            {"approve": False, **signed},
            signed,
            {"approve": True, **digest_only},
        ):
            reply = json.loads(self.exchange(lambda: self.send(request)))
            self.assertEqual(reply, {"ok": False, "reason": "bad-request"})
        self.peer_uid = UID

        def unanswered():
            try:
                return self.send({"approve": True, **signed})
            except OSError:
                return b""

        self.assertEqual(self.exchange(unanswered), b"")
        self.assertEqual(len(self.records()), 1)


if __name__ == "__main__":
    unittest.main()
