"""--run raises a stalled lead to another team's lead. SYNTHETIC roles and reviewer.

Needs a paired routing snapshot that has CommitmentRouter.watch_leads.
"""
import dataclasses
import hashlib
import json
import os
import unittest

from agent_lifecycle.service import Peer

from . import test_run as base
from .test_runtime import UID

COORDINATOR_TOKEN = "disposable-coordinator-token"


class StallFixture(base.RunFixture):
    def setUp(self):
        super().setUp()
        token = self.write("exec.token", COORDINATOR_TOKEN + "\n", 0o600)
        self.data["teams"]["exec"] = {"lead": "coord", "workers": [], "token_file": token}
        self.data["roles"]["coord"] = {"uid": UID + 4}
        self.write(
            "bindings.json",
            json.dumps(
                {
                    "roles": {
                        "ops": {"lead": "lead", "token_sha256": self.digest},
                        "exec": {
                            "lead": "coord",
                            "token_sha256": hashlib.sha256(
                                COORDINATOR_TOKEN.encode()
                            ).hexdigest(),
                        },
                    }
                }
            ),
            0o644,
        )
        self.run_data["roles"]["coord"] = dict(self.run_data["roles"]["lead"])
        self.run_data["coordinators"] = {"ops": "coord"}

    def stalls(self, runner):
        return [dict(r) for r in runner.host.router._all("SELECT * FROM stalls ORDER BY id")]

    def picked(self, runner):
        return any(s["picked_by"] == "coord" for s in self.stalls(runner))

    def unauthorized(self, runner):
        """A root the lead recorded and left. Made through the host, as the lead."""
        self.request()
        self.drive(runner, lambda: "Ev1" in runner.offers, "never offered")
        grant, body = runner.offers["Ev1"]
        runner.host.router.open_commitment(
            runner.host.tokens["lead"],
            role="ops",
            grant=grant,
            payload=json.dumps({"request_id": "Ev1", "text_sha256": body["text_sha256"]}),
            criteria="c",
            authority=["change"],
            dedupe_key=grant,
            deadline=body["deadline"],
        )


class CoordinatorTest(StallFixture):
    def test_a_lost_lead_reaches_the_coordinator_once_across_restart(self):
        runner = self.start()
        lead = self.role("lead", mode="ignore-root")
        self.role("slacker")
        self.role("coord")
        self.ready(runner, "lead", "slacker", "coord")
        self.unauthorized(runner)
        self.assertEqual(self.settle(runner)["stalled"], [])
        lead.kill()
        lead.wait()
        self.drive(runner, lambda: self.picked(runner), "never picked up")
        report = self.settle(runner)
        self.assertEqual((report["stalled"], report["uncoordinated"]), (["stall-1"], []))
        runner.close()
        for child in self.children:
            child.wait(10)
        again = self.start()
        self.role("coord")
        self.ready(again, "coord")
        # Not every role is ready yet: the saved stall is neither watched nor moved.
        self.assertEqual(self.settle(again)["stalled"], [])
        (stall,) = self.stalls(again)
        self.assertEqual((stall["condition"], stall["picked_by"]), ("gone", "coord"))
        self.assertEqual(again.host.router.show(1)["authorization"], "pending")
        self.assertEqual(again.host.router.show(1)["attempts"], [])
        self.role("lead", mode="ignore-root")
        self.role("slacker")
        self.ready(again, "lead", "slacker", "coord")
        self.assertEqual(self.settle(again)["stalled"], ["stall-1"])
        (stall,) = self.stalls(again)
        self.assertEqual(stall["picked_by"], "coord")
        self.assertEqual(again.host.router.show(1)["authorization"], "pending")
        self.assertEqual(again.host.router.show(1)["attempts"], [])

    def test_a_lead_holding_a_prompt_is_raised(self):
        runner = self.start()
        self.role("lead", mode="ignore-root")
        self.role("slacker")
        self.role("coord")
        self.ready(runner, "lead", "slacker", "coord")
        self.unauthorized(runner)
        # SYNTHETIC: the held approval itself is covered by test_run.
        runner.launcher.channels["lead"].prompts["approval-9"] = "item/synthetic"
        self.drive(runner, lambda: self.picked(runner), "never picked up")
        self.assertEqual(self.stalls(runner)[0]["condition"], "prompt-held")
        replies = [m for m in self.log("lead", "received") if "method" not in m]
        self.assertNotIn("approval-9", [m.get("id") for m in replies])

    def monitor(self):
        with open(os.path.join(self.feed, "monitor.json"), encoding="utf-8") as handle:
            return json.load(handle)["missed_pickups"]

    def test_a_lead_missing_at_startup_leaves_the_queue_untouched(self):
        runner = self.start()
        self.role("slacker")
        self.role("coord")
        self.ready(runner, "slacker", "coord")
        self.system.broker_class.run_once = lambda: self.fail("the queue was read")
        self.request()
        runner.stall_after = 0
        report = self.settle(runner, 20)
        self.assertNotIn("failed", report)
        self.assertFalse(report["released"])
        self.assertEqual(report["connected"], ["coord", "slacker"])
        self.assertEqual((report["stalled"], report["awaiting_root"]), ([], []))
        self.assertEqual(self.stalls(runner), [])
        self.assertFalse(os.path.exists(os.path.join(self.feed, "monitor.json")))
        self.assertEqual(runner.host.router.list_tasks(), [])
        self.assertEqual(len(self.turns("coord")), 1)  # only the ready request

    def test_a_request_for_a_missing_lead_is_raised_without_work(self):
        runner = self.start()
        lead = self.role("lead")
        self.role("slacker")
        self.role("coord")
        self.ready(runner, "lead", "slacker", "coord")
        self.assertTrue(runner.gate_open())
        lead.kill()
        lead.wait()
        # SYNTHETIC: a lead that is merely absent, not proven gone, so that the
        # grace period applies as it does to one the broker cannot account for.
        state = runner._lead_state
        runner._lead_state = lambda name, records: (
            ("", "absent") if name == "lead" else state(name, records)
        )
        self.settle(runner)
        self.request()
        self.assertEqual(self.settle(runner)["stalled"], [])
        runner.stall_after = 0  # rather than wait out the real grace period
        self.drive(runner, lambda: self.picked(runner), "never picked up")
        report = self.settle(runner)
        self.assertEqual((report["stalled"], report["awaiting_root"]), (["stall-1"], ["Ev1"]))
        self.assertEqual(runner.host.router.list_tasks(), [])
        path = os.path.join(self.feed, "monitor.json")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        (entry,) = self.monitor()
        self.assertEqual((entry["grant_id"], entry["picked_by"]), ("g-Ev1", "coord"))
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertNotIn(base.ASKED, text)
        self.assertNotIn("slack:", text)

    def unpicked(self):
        """An open stall whose coordinator was asked and has not taken it."""
        runner = self.start()
        self.role("lead", mode="ignore-root")
        self.role("slacker")
        self.role("coord", mode="no-ack")
        self.ready(runner, "lead", "slacker", "coord")
        self.unauthorized(runner)
        runner.stall_after = 0
        self.drive(runner, lambda: self.stalls(runner), "never stalled")
        self.settle(runner)
        (stall,) = self.stalls(runner)
        self.assertIsNone(stall["picked_by"])
        return runner, {"incident_id": f"stall-{stall['id']}", "attempt_id": 0}

    def pickup(self, runner, role, args):
        pid = runner.launcher.channels[role].process["pid"]
        peer = Peer(pid, self.data["roles"][role]["uid"])
        return runner.launcher.service.handle(peer, {"op": "pickup", "args": args})

    def refused_pickup(self, runner, role, args):
        self.assertFalse(runner.launcher.service.screen("pickup", args, role))
        self.assertEqual(
            self.pickup(runner, role, args), {"ok": False, "reason": "bad-request"}
        )

    def test_the_assigned_coordinator_takes_it_once(self):
        runner, args = self.unpicked()
        self.assertTrue(runner.launcher.service.screen("pickup", args, "coord"))
        self.assertTrue(self.pickup(runner, "coord", args)["ok"])
        self.assertEqual(self.stalls(runner)[0]["picked_by"], "coord")
        self.refused_pickup(runner, "coord", args)

    def test_no_other_owner_or_invented_id_is_accepted(self):
        runner, args = self.unpicked()
        for role in ("lead", "slacker"):
            with self.subTest(role=role):
                self.refused_pickup(runner, role, args)
        for changes in (
            {"incident_id": "stall-999"},
            {"incident_id": "stall-01"},
            {"incident_id": "stall-"},
            {"attempt_id": 1},
            {"attempt_id": False},
        ):
            with self.subTest(changes=changes):
                self.refused_pickup(runner, "coord", {**args, **changes})
        self.assertFalse(runner.launcher.service.screen("pickup", args))
        self.assertIsNone(self.stalls(runner)[0]["picked_by"])

    def test_a_replaced_coordinator_or_closed_stall_is_stale(self):
        runner, args = self.unpicked()
        current = runner.config
        runner.config = dataclasses.replace(current, coordinators={})
        self.refused_pickup(runner, "coord", args)
        runner.config = current
        runner.host.router.reconcile_stall(
            args["incident_id"], 0, "handled", registrar=runner.host.registrar
        )
        self.refused_pickup(runner, "coord", args)
        self.assertIsNone(self.stalls(runner)[0]["picked_by"])

    def test_a_coordinator_must_lead_another_team(self):
        for bad in ({"ops": "lead"}, {"ops": "slacker"}, {"other": "coord"}):
            with self.subTest(bad=bad):
                self.run_data["coordinators"] = bad
                self.refused("bad-coordinator", self.config)


if __name__ == "__main__":
    unittest.main()
