#!/usr/bin/env python3
"""Isolated semantic checks on synthetic in-memory records."""
import copy
import json
import unittest
from datetime import datetime, timezone

from validate_semantics import ROOT, check_records


class SemanticTests(unittest.TestCase):
    def setUp(self):
        self.model = json.loads((ROOT / "backlabel.json").read_text())["execution"]["state_model"]
        self.now = datetime(2026, 1, 2, tzinfo=timezone.utc)
        stamp = "2026-01-01T00:00:00Z"
        self.instance = dict(instance_id="synthetic", repository_commit="revision", created_at=stamp)
        self.execution = dict(self.instance, execution_id="execution", procedure_id="procedure",
                              operation="operation", parameters_digest="digest", state="authorized",
                              updated_at=stamp, authorization_ids=["authorization"],
                              verification_ids=[], unresolved_findings=[],
                              transition_history=[
                                  dict(from_state="pending", to_state="assessing", recorded_at=stamp),
                                  dict(from_state="assessing", to_state="authorized", recorded_at=stamp)])
        self.authorization = dict(self.execution, authorization_id="authorization",
                                  decision="approved", issued_at=stamp,
                                  expires_at="2026-01-03T00:00:00Z")
        self.registry = dict(instance_id="synthetic", identities=[
            dict(instance_id="synthetic", identity_id="human", identity_type="human",
                 key_id="key", public_key="synthetic-key")])
        self.verifications = []

    def check(self):
        check_records(self.instance, self.execution, [self.authorization],
                      self.verifications, self.registry, self.model, self.now)

    def test_valid(self):
        self.check()

    def test_bindings(self):
        for field in ("instance_id", "execution_id", "procedure_id", "operation",
                      "repository_commit", "parameters_digest"):
            with self.subTest(field=field):
                original = self.authorization[field]
                self.authorization[field] = "different"
                with self.assertRaises(ValueError):
                    self.check()
                self.authorization[field] = original

    def test_expired(self):
        self.authorization["expires_at"] = self.now.isoformat()
        with self.assertRaisesRegex(ValueError, "authorization_expired"):
            self.check()

    def test_denied_or_revoked(self):
        for decision in ("denied", "revoked"):
            with self.subTest(decision=decision):
                self.authorization["decision"] = decision
                with self.assertRaisesRegex(ValueError, "authorization_not_approved"):
                    self.check()

    def test_history(self):
        self.execution["transition_history"][0]["to_state"] = "completed"
        with self.assertRaisesRegex(ValueError, "forbidden_transition"):
            self.check()

    def test_history_time(self):
        self.execution["transition_history"][0]["recorded_at"] = "2025-01-01T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "history_time_order"):
            self.check()

    def test_final_state(self):
        self.execution["state"] = "pending"
        with self.assertRaisesRegex(ValueError, "history_final_state"):
            self.check()

    def test_missing_reference(self):
        self.execution["authorization_ids"] = []
        with self.assertRaisesRegex(ValueError, "record_reference_mismatch"):
            self.check()

    def test_duplicate_key(self):
        self.registry["identities"].append(copy.deepcopy(self.registry["identities"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate_key_id"):
            self.check()

    def test_identity_type(self):
        entry = dict(self.registry["identities"][0], key_id="other", identity_type="agent")
        self.registry["identities"].append(entry)
        with self.assertRaisesRegex(ValueError, "inconsistent_identity_type"):
            self.check()

    def test_authorized_without_record(self):
        self.execution["authorization_ids"] = []
        with self.assertRaisesRegex(ValueError, "authorization_missing"):
            check_records(self.instance, self.execution, [], [], self.registry,
                          self.model, self.now)

    def test_completion_without_evidence(self):
        self.execution["transition_history"].extend(
            dict(from_state=a, to_state=b, recorded_at=self.execution["updated_at"])
            for a, b in (("authorized", "executing"), ("executing", "verifying"),
                         ("verifying", "completed")))
        self.execution["state"] = "completed"
        with self.assertRaisesRegex(ValueError, "completion_evidence_missing"):
            self.check()


if __name__ == "__main__":
    unittest.main(verbosity=2)
