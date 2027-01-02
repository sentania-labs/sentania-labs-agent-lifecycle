"""The evidence verifier, with root ownership simulated and a stand-in router."""

import hashlib
import json
import os
import threading
import unittest

from agent_lifecycle.evidence import BINDING, Evidence, review_digest

from .test_runtime import Fixture

REFERENCE = "ev-" + "a" * 32
OTHER = "ev-" + "b" * 32
OUTCOME = hashlib.sha256(b"outcome").hexdigest()
SUMMARY = "The change is done."


class Router:
    def __init__(self):
        self.record = {
            "role": "ops",
            "route": "slack:Ev1",
            "authority": ["change"],
            "parent_id": None,
            "phase": "executing",
            "executor_evidence": None,
            "verified_evidence": None,
        }
        self.reports = []

    def commitment(self, task):
        return dict(self.record)

    def show(self, task):
        return {"attempt_id": 3, "reports": list(self.reports)}


class EvidenceTest(Fixture):
    def setUp(self):
        super().setUp()
        self.system.evidence_dir = self.mkdir("evidence", 0o755)
        self.system.root_owned.add(self.system.evidence_dir)
        self.router = Router()

    def verifier(self):
        evidence = Evidence(self.system, self.state, lambda: self.now)
        evidence.router = self.router
        return evidence

    def attest(self, name=REFERENCE, **changes):
        """Root's record in `name`.json; `changes` may make it claim otherwise."""
        record = {
            "version": 1,
            "reference": name,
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
            "task_sha256": "1" * 64,
            "expected_sha256": "2" * 64,
            "observed_sha256": "2" * 64,
            "issued": self.now,
            "expires": self.now + 60,
            **changes,
        }
        record.setdefault(
            "review_sha256", review_digest({k: record[k] for k in BINDING})
        )
        path = self.write(
            os.path.join("evidence", name + ".json"), json.dumps(record), 0o644
        )
        self.system.root_owned.add(path)
        return f"{name}:{OUTCOME}"

    def context(self, **changes):
        return {
            "task": 1,
            "attempt": 3,
            "agent": "slacker",
            "generation": 1,
            "revision": 5,
            **changes,
        }

    def test_the_exact_binding_and_its_duplicate_across_restart(self):
        claim = self.attest()
        self.assertTrue(self.verifier().precheck(1, 3, 5, claim))
        self.assertTrue(self.verifier().verify(self.context(), claim))
        self.assertTrue(self.verifier().verify(self.context(), claim))

    def test_every_mismatched_field_is_refused(self):
        cases = {
            "version": 2,
            "reference": OTHER,
            "stage": "closure",
            "role": "dev",
            "agent": "other",
            "generation": 2,
            "task": 2,
            "attempt": 4,
            "revision": 6,
            "outcome_sha256": "0" * 64,
            "origin": "slack:Ev2",
            "authority": ["change", "delete"],
            "worker_attempt": 3,
            "summary_sha256": "0" * 64,
            "expires": 0,
            "issued": self.now + 1,
            "review_sha256": "0" * 64,
            "task_sha256": "task",
            "observed_sha256": "0" * 64,
        }
        for key, value in cases.items():
            with self.subTest(key):
                claim = self.attest(**{key: value})
                self.assertFalse(self.verifier().verify(self.context(), claim))
        self.assertFalse(
            self.verifier().verify(self.context(task=True), self.attest())
        )

    def test_absent_untrusted_and_free_text_evidence_are_refused(self):
        verifier = self.verifier()
        absent = f"{OTHER}:{OUTCOME}"
        for claim in (absent, "I finished it", "", None):
            self.assertFalse(verifier.verify(self.context(), claim))
            self.assertFalse(verifier.precheck(1, 3, 5, claim))
        claim = self.attest()
        self.system.root_owned.remove(
            os.path.join(self.system.evidence_dir, REFERENCE + ".json")
        )
        self.assertFalse(verifier.verify(self.context(), claim))

    def test_a_failing_router_refuses(self):
        verifier = self.verifier()
        verifier.router = None
        self.assertFalse(verifier.verify(self.context(), self.attest()))

    def test_replay_and_a_conflicting_second_record_are_refused(self):
        claim = self.attest()
        self.assertTrue(self.verifier().verify(self.context(), claim))
        self.assertFalse(
            self.verifier().verify(self.context(revision=6), self.attest(revision=6))
        )
        other = self.attest(OTHER)
        self.assertFalse(self.verifier().verify(self.context(), other))

    def test_an_expired_unapplied_reservation_is_replaced_across_restart(self):
        first = self.attest()
        self.assertTrue(self.verifier().verify(self.context(), first))
        self.now += 61
        second = self.attest(OTHER)
        self.assertTrue(self.verifier().verify(self.context(), second))
        self.assertTrue(self.verifier().verify(self.context(), second))
        self.assertFalse(self.verifier().verify(self.context(), first))

    def test_an_applied_reservation_is_never_replaced(self):
        first = self.attest()
        self.assertTrue(self.verifier().verify(self.context(), first))
        self.now += 61
        for disposition in ("applied", "accepted"):
            self.router.reports = [{"evidence": first, "disposition": disposition}]
            other = self.attest(OTHER)
            self.assertFalse(self.verifier().verify(self.context(), other))
        self.router.reports = [{"evidence": first, "disposition": "late"}]
        self.assertTrue(self.verifier().verify(self.context(), other))

    def test_an_unreadable_router_keeps_the_reservation(self):
        self.assertTrue(self.verifier().verify(self.context(), self.attest()))
        self.now += 61
        other = self.attest(OTHER)
        show, self.router.show = self.router.show, None
        self.assertFalse(self.verifier().verify(self.context(), other))
        self.router.show = show
        self.assertTrue(self.verifier().verify(self.context(), other))

    def test_an_applied_closure_is_never_replaced(self):
        context = self.context(agent="lead", attempt=0, revision=7)
        claim = self.closure()
        self.assertTrue(self.verifier().verify(context, claim))
        self.router.record["verified_evidence"] = claim
        self.now += 61
        third = "ev-" + "c" * 32
        fields = {
            "stage": "closure",
            "agent": "lead",
            "attempt": 0,
            "revision": 7,
            "worker_attempt": 3,
            "summary_sha256": hashlib.sha256(SUMMARY.encode()).hexdigest(),
        }
        self.assertFalse(
            self.verifier().verify(context, self.attest(third, **fields))
        )

    def test_concurrent_conflicting_claims_consume_once(self):
        claims = [self.attest(REFERENCE), self.attest(OTHER)]
        self.verifier()
        results = []
        threads = [
            threading.Thread(
                target=lambda c=c: results.append(
                    self.verifier().verify(self.context(), c)
                )
            )
            for c in claims
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(sorted(results), [False, True])

    def test_a_closure_needs_the_accepted_works_result(self):
        context = self.context(agent="lead", attempt=0, revision=7)
        other = {"expected_sha256": "3" * 64, "observed_sha256": "3" * 64}
        claim = self.closure(**other)
        self.assertFalse(self.verifier().verify(context, claim))
        self.assertTrue(self.verifier().verify(context, self.closure()))

    def test_a_closure_without_consumed_work_is_refused(self):
        context = self.context(agent="lead", attempt=0, revision=7)
        claim = self.closure(consume_work=False)
        self.assertFalse(self.verifier().verify(context, claim))

    def closure(self, consume_work=True, **changes):
        if consume_work:  # the applied report's record, which verify consumed
            self.verifier().verify(self.context(), self.attest())
        self.router.record.update(
            phase="verifying", executor_evidence=f"{REFERENCE}:{OUTCOME}"
        )
        fields = {
            "stage": "closure",
            "agent": "lead",
            "attempt": 0,
            "revision": 7,
            "worker_attempt": 3,
            "summary_sha256": hashlib.sha256(SUMMARY.encode()).hexdigest(),
            **changes,
        }
        return self.attest(OTHER, **fields)

    def test_closure_links_the_worker_and_approves_one_summary(self):
        context = self.context(agent="lead", attempt=0, revision=7)
        for changes in ({"worker_attempt": 2}, {"summary_sha256": None}):
            with self.subTest(changes=changes):
                claim = self.closure(**changes)
                self.assertFalse(self.verifier().verify(context, claim))
        claim = self.closure()
        self.router.record["executor_evidence"] = f"{REFERENCE}:{'0' * 64}"
        self.assertFalse(self.verifier().verify(context, claim))
        claim = self.closure()
        self.assertFalse(self.verifier().approve(context, SUMMARY))  # not consumed
        self.assertTrue(self.verifier().verify(context, claim))
        self.assertTrue(self.verifier().approve(context, SUMMARY))
        self.assertFalse(self.verifier().approve(context, "Something else."))
        self.now += 61
        self.assertFalse(self.verifier().approve(context, SUMMARY))


if __name__ == "__main__":
    unittest.main()
