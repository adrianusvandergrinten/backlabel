#!/usr/bin/env python3
import json
import tempfile
import unittest
from datetime import datetime, timezone
from uuid import uuid4

from execution import transition, interruption_status
from persistence import Store
from validate_semantics import ROOT


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(directory.cleanup)
        self.store = Store(directory.name)
        self.model = json.loads((ROOT / "backlabel.json").read_text())["execution"]["state_model"]
        self.eid, self.aid = str(uuid4()), str(uuid4())
        self.now = datetime.now(timezone.utc)
        self.record = dict(execution_id=self.eid, synthetic_only=True, state="authorized",
                           authorization_ids=[self.aid], transition_history=[],
                           updated_at=self.now.isoformat())
        with self.store.transaction():
            self.store.write("execution-" + self.eid, self.record)

    def advance(self, expected="authorized", target="executing", aid=None):
        return transition(self.store, self.eid, expected, target, self.model,
                          "synthetic-agent", self.now, aid)

    def test_advance(self):
        record = self.advance(aid=self.aid)
        self.assertEqual(record["state"], "executing")
        self.assertEqual(interruption_status(record), "reassessment_required")

    def test_missing_approval(self):
        with self.assertRaisesRegex(ValueError, "synthetic_authorization_required"):
            self.advance()

    def test_stale(self):
        self.advance(aid=self.aid)
        with self.assertRaisesRegex(ValueError, "stale_state"):
            self.advance(aid=self.aid)

    def test_consumed(self):
        with self.store.transaction():
            self.store.consume("authorization", self.aid, self.eid)
        with self.assertRaisesRegex(ValueError, "already_consumed"):
            self.advance(aid=self.aid)

    def test_completion_blocked(self):
        self.advance(aid=self.aid)
        self.advance("executing", "verifying")
        with self.assertRaisesRegex(ValueError, "completion_guard_not_implemented"):
            self.advance("verifying", "completed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
