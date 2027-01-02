"""Opt-in: --run with the bridge's real broker and store, and a fake Slack.

Needs BRIDGE_DIR naming the reviewed agent-bridge tree (commitment_broker.py,
commitment_handoff.py, commitment_adapter.py, store.py) and the routing snapshot.
No Slack is contacted: the test takes posts from the outbox and marks them sent.
Uids are simulated as in tests/test_run.py.
"""

import os
import sys
import threading
import time
import unittest

from agent_lifecycle.bridge_link import BridgeLink, serve_once
from agent_lifecycle.service import listen

from .test_run import KEY, RunFixture

BRIDGE = os.environ.get("BRIDGE_DIR")


@unittest.skipUnless(BRIDGE, "BRIDGE_DIR not set")
class BridgeRunTest(RunFixture):
    def setUp(self):
        super().setUp()
        sys.path.append(BRIDGE)
        self.addCleanup(sys.path.remove, BRIDGE)
        from commitment_adapter import CommitmentBridge, NotQueued
        from commitment_broker import CommitmentBroker
        from commitment_handoff import seal, unseal
        from store import Store

        self.system.handoff = lambda: (seal, unseal)

        private = self.mkdir("slack", 0o700)
        self.store = Store(os.path.join(private, "queue.db"))
        self.store.stamp("live T1 A1 U1 C1 B1")
        self.bridge = CommitmentBridge(self.store, KEY.encode())
        self.system.commitments = lambda: CommitmentBroker
        self.posted = []

        path = self.run_data["bridge_socket"]
        listener = listen(path)
        listener.settimeout(0.1)
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    serve_once(listener, self.bridge, os.getuid(), NotQueued)
                except OSError:
                    pass

        thread = threading.Thread(target=serve)
        thread.start()

        def end():
            stop.set()
            thread.join(15)
            listener.close()

        self.addCleanup(end)
        self.link = BridgeLink(path, os.getuid())

    def slack(self):
        item = self.store.next_outgoing()
        if item:
            self.posted.append(item["text"])
            self.store.finish_outgoing(item["seq"], "sent", slack_ts="9.0")

    def test_captured_request_to_one_completion_post(self):
        self.store.add_request(
            {
                "kind": "owner",
                "id": "Ev1",
                "team": "T1",
                "user": "U1",
                "channel": "D1",
                "ts": "1.0",
                "thread_ts": "",
                "conversation": "D1",
                "text": "please do it",
            }
        )
        claimed = self.store.claim(300)
        self.bridge.capture(
            "Ev1",
            claimed["lease"],
            role="ops",
            authority=["change"],
            deadline=time.time() + 3600,
            ack="on it",
        )
        runner = self.start(bridge=self.link)
        children = self.both(runner)

        def delivered():
            self.slack()
            tasks = runner.host.router.list_tasks()
            return tasks and runner.host.router.return_status(1) == "delivered"

        self.drive(runner, delivered, "never delivered")
        runner.close()
        for child in children:
            child.wait(10)
        again = self.start(bridge=self.link)
        self.both(again)
        self.settle(again)
        self.slack()
        self.assertEqual(
            self.posted,
            ["Received, not yet complete: on it", "Completed and verified."],
        )
        self.assertEqual(again.host.router.commitment(1)["phase"], "closed")


if __name__ == "__main__":
    unittest.main()
