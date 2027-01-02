#!/usr/bin/env python3
"""Synthetic integration, deliberately not an operational authorization test."""
import hashlib
import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from enrollment import issue_candidate, consume_issued_candidate, encode
from execution import guarded_candidate_start, guarded_candidate_complete, transition
from persistence import Store
from trust import fingerprint, signer_line
from validate_semantics import ROOT


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = Store(self.root)
        self.key = self.root / "key"
        other = self.root / "other"
        self.verifier_key = self.root / "verifier"
        for key in (self.key, other, self.verifier_key):
            self.run_key("-t", "ed25519", "-N", "", "-f", key)
        public = " ".join((self.root / "key.pub").read_text().split()[:2])
        self.public = public
        self.now = datetime.now(timezone.utc)
        stamp = (self.now - timedelta(seconds=5)).isoformat()
        self.instance = dict(schema_version="1.0.0", instance_id=str(uuid4()),
                             repository_commit="synthetic", created_at=stamp,
                             repository_source="https://example.invalid/repository")
        self.eid, self.aid, human = str(uuid4()), str(uuid4()), str(uuid4())
        self.parameters = b"synthetic"
        self.record = dict({k: v for k, v in self.instance.items() if k != "repository_source"},
            execution_id=self.eid, procedure_id="synthetic",
            operation="synthetic", parameters_digest="sha256:" + hashlib.sha256(self.parameters).hexdigest(),
            executor_identity=str(uuid4()), synthetic_only=True, state="authorized",
            updated_at=stamp, authorization_ids=[self.aid], verification_ids=[],
            unresolved_findings=[], transition_history=[
                dict(from_state="pending", to_state="assessing", recorded_at=stamp),
                dict(from_state="assessing", to_state="authorized", recorded_at=stamp)])
        for step in self.record["transition_history"]:
            step["executor_identity"] = self.record["executor_identity"]
        entry = dict(schema_version="1.0.0", enrolled_at=stamp, enrollment_evidence={},
            instance_id=self.instance["instance_id"], identity_id=human,
            identity_type="human", key_id=str(uuid4()), status="active",
            key_purpose="authorization", public_key=public, fingerprint=fingerprint(public))
        self.registry = dict(schema_version="1.0.0", revision=1, updated_at=stamp,
                             instance_id=self.instance["instance_id"], identities=[entry])
        self.verifier = str(uuid4())
        verifier_public = " ".join((self.root / "verifier.pub").read_text().split()[:2])
        self.registry["identities"].append(dict(entry, identity_id=self.verifier,
            key_id=str(uuid4()), key_purpose="verification", public_key=verifier_public,
            fingerprint=fingerprint(verifier_public)))
        self.verifier_allowed = self.root / "verifier-allowed"
        self.verifier_allowed.write_text(self.verifier + ' namespaces="backlabel.verification" '
                                         + verifier_public + "\n")
        approval = dict({k: self.record[k] for k in ("schema_version", "instance_id",
            "execution_id", "procedure_id", "operation", "repository_commit", "parameters_digest")},
                        authorization_evidence={}, authorization_id=self.aid, authorizer_identity=human,
                        decision="approved", scope="synthetic", issued_at=stamp,
                        expires_at=(self.now + timedelta(minutes=5)).isoformat())
        self.approval = approval
        self.payload = json.dumps(approval).encode()
        path = self.root / "approval"
        path.write_bytes(self.payload)
        self.run_key("-Y", "sign", "-f", self.key, "-n", "backlabel.authorization", path)
        self.signature = self.root / "approval.sig"
        self.allowed, self.revoked = self.root / "allowed", self.root / "revoked"
        self.allowed.write_text(signer_line(entry) + "\n")
        self.run_key("-k", "-f", self.revoked, self.root / "other.pub")
        self.model = json.loads((ROOT / "backlabel.json").read_text())["execution"]["state_model"]
        self.evidence = {"synthetic": {"outcome": "passed", "evidence": {"test": True}}}
        with self.store.transaction():
            self.store.write("execution-" + self.eid, self.record)

    def run_key(self, *args):
        subprocess.run(["/usr/bin/ssh-keygen", *map(str, args)], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def start(self):
        return guarded_candidate_start(self.store, self.eid, self.instance, self.registry,
            self.payload, self.signature, "synthetic", self.parameters,
            self.allowed, self.revoked, ["synthetic"], self.evidence, self.model)

    def test_snapshot_mismatch_blocks_start(self):
        self.allowed.write_text("wrong")
        with self.assertRaisesRegex(ValueError, "snapshot_signer_mismatch"):
            self.start()

    def test_snapshot_copies_assessed_bytes(self):
        from trust import assessed_candidate_files
        with assessed_candidate_files(self.instance, self.registry, self.allowed,
                self.revoked, "backlabel.authorization",
                self.approval["authorizer_identity"]) as (allowed, revoked):
            original = allowed.read_bytes()
            self.allowed.write_text("wrong")
            self.assertEqual(allowed.read_bytes(), original)
            self.assertEqual(revoked.read_bytes(), self.revoked.read_bytes())

    def test_missing_approval_evidence(self):
        verification = self.verification()
        with self.store.transaction():
            self.store.write("approval-evidence-" + self.aid, {"binding": self.eid})
        with self.assertRaisesRegex(ValueError, "approval_evidence_mismatch"):
            self.complete(verification)

    def test_readiness_blocks_operational_use(self):
        from trust import readiness_findings
        self.assertIn("protected_operational_candidate_not_deployed", readiness_findings())

    def test_pending_update_blocks_start(self):
        with self.store.transaction():
            self.store.write("pending-update", {"binding": self.eid, "pending": True})
        with self.assertRaisesRegex(ValueError, "interrupted_update"):
            self.start()

    def test_pending_update_blocks_completion(self):
        verification = self.verification()
        with self.store.transaction():
            self.store.write("pending-update", {"binding": self.eid, "pending": True})
        with self.assertRaisesRegex(ValueError, "interrupted_update"):
            self.complete(verification)

    def test_start_and_interruption(self):
        self.assertEqual(self.start()["state"], "executing")
        with self.assertRaisesRegex(ValueError, "reassessment_or_authorization_required"):
            self.start()

    def test_missing_evidence(self):
        self.evidence = {}
        with self.assertRaisesRegex(ValueError, "evidence_coverage"):
            self.start()

    def test_pending_evidence(self):
        self.evidence["synthetic"]["outcome"] = "pending"
        with self.assertRaisesRegex(ValueError, "required_evidence_not_passed"):
            self.start()

    def test_signature(self):
        self.payload += b" "
        with self.assertRaisesRegex(ValueError, "signature_rejected"):
            self.start()

    def test_consumed(self):
        with self.store.transaction():
            self.store.consume("authorization", self.aid, self.eid)
        with self.assertRaisesRegex(ValueError, "already_consumed"):
            self.start()

    def test_structural_rejection(self):
        with self.store.transaction():
            record = self.store.read("execution-" + self.eid)
            record["unexpected"] = True
            self.store.write("execution-" + self.eid, record)
        with self.assertRaisesRegex(ValueError, "structural_execution"):
            self.start()
        with self.store.transaction():
            self.assertIsNone(self.store.read("authorization-" + self.aid))

    def verification(self):
        self.start()
        transition(self.store, self.eid, "executing", "verifying", self.model,
                   self.record["executor_identity"], datetime.now(timezone.utc))
        return dict({k: self.record[k] for k in ("schema_version", "instance_id",
            "execution_id", "procedure_id", "operation", "repository_commit")},
            verification_id=str(uuid4()), verifier_identity=self.verifier,
            verified_at=datetime.now(timezone.utc).isoformat(), outcome="passed",
            unresolved_findings=[], conditions=[
                dict(condition="synthetic", outcome="passed", evidence={"test": True})])

    def signed_verification(self, verification, namespace="backlabel.verification"):
        payload = json.dumps(verification).encode()
        path = self.root / ("verification-" + str(uuid4()))
        path.write_bytes(payload)
        self.run_key("-Y", "sign", "-f", self.verifier_key, "-n", namespace, path)
        return payload, Path(str(path) + ".sig")

    def complete_signed(self, payload, signature):
        return guarded_candidate_complete(self.store, self.eid, self.instance,
            self.registry, self.payload, payload, signature, self.verifier_allowed,
            self.revoked, ["synthetic"], self.model)

    def complete(self, verification):
        return self.complete_signed(*self.signed_verification(verification))

    def test_completion(self):
        self.assertEqual(self.complete(self.verification())["state"], "completed")

    def test_completion_missing_evidence(self):
        verification = self.verification()
        verification["conditions"] = []
        with self.assertRaisesRegex(ValueError, "evidence_coverage"):
            self.complete(verification)

    def test_completion_self_verification(self):
        verification = self.verification()
        verification["verifier_identity"] = self.record["executor_identity"]
        with self.assertRaisesRegex(ValueError, "independent_verifier_required"):
            self.complete(verification)

    def test_completion_pending(self):
        verification = self.verification()
        verification["conditions"][0]["outcome"] = "pending"
        with self.assertRaisesRegex(ValueError, "required_evidence_not_passed"):
            self.complete(verification)

    def test_verification_tampered(self):
        payload, signature = self.signed_verification(self.verification())
        with self.assertRaisesRegex(ValueError, "signature_rejected"):
            self.complete_signed(payload + b" ", signature)

    def test_verification_wrong_namespace(self):
        payload, signature = self.signed_verification(self.verification(), "backlabel.authorization")
        with self.assertRaisesRegex(ValueError, "signature_rejected"):
            self.complete_signed(payload, signature)

    def test_verification_revoked(self):
        verification = self.verification()
        self.run_key("-k", "-u", "-f", self.revoked, self.root / "verifier.pub")
        with self.assertRaisesRegex(ValueError, "signature_rejected"):
            self.complete(verification)

    def test_verification_untrusted(self):
        verification = self.verification()
        self.registry["identities"][-1]["status"] = "revoked"
        with self.assertRaisesRegex(ValueError, "unique_active_snapshot_key"):
            self.complete(verification)

    def test_approval_substitution(self):
        verification = self.verification()
        self.payload += b" "
        with self.assertRaisesRegex(ValueError, "approval_digest_mismatch"):
            self.complete(verification)

    def test_verification_replay(self):
        verification = self.verification()
        with self.store.transaction():
            self.store.write("verification-" + verification["verification_id"], {"binding": self.eid})
        with self.assertRaisesRegex(ValueError, "verification_replayed"):
            self.complete(verification)

    def test_challenge_consumption(self):
        iid = self.instance["instance_id"]
        record = issue_candidate(self.store, iid, self.public, self.now)
        path = self.root / "challenge"
        path.write_bytes(encode(record))
        self.run_key("-Y", "sign", "-f", self.key, "-n", "backlabel.enrollment", path)
        args = (self.store, record, iid, self.public, self.root / "challenge.sig", self.now)
        consume_issued_candidate(*args)
        with self.assertRaisesRegex(ValueError, "already_consumed"):
            consume_issued_candidate(*args)


if __name__ == "__main__":
    unittest.main(verbosity=2)
