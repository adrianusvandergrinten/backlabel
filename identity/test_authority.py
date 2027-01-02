#!/usr/bin/env python3
"""Synthetic candidate checks and isolated native signature tests."""
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from validate_authority import check_candidate, native_verify, verify_candidate


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 1, 2, tzinfo=timezone.utc)
        self.parameters = b"synthetic"
        self.execution = dict(instance_id="instance", execution_id="execution",
                              procedure_id="procedure", operation="operation",
                              repository_commit="revision", executor_identity="agent",
                              parameters_digest="sha256:" + hashlib.sha256(self.parameters).hexdigest())
        self.record = dict(self.execution, decision="approved", scope="synthetic",
                           authorizer_identity="human", issued_at="2026-01-01T00:00:00Z",
                           expires_at="2026-01-03T00:00:00Z")
        self.entry = dict(instance_id="instance", identity_id="human",
                          identity_type="human", status="active", key_purpose="authorization")
        self.registry = dict(instance_id="instance", identities=[self.entry])

    def check(self):
        return check_candidate(self.record, self.execution, self.registry,
                               "synthetic", self.parameters, self.now)

    def test_valid(self):
        self.assertEqual(self.check(), self.entry)

    def test_bindings(self):
        for field in ("instance_id", "execution_id", "procedure_id", "operation",
                      "repository_commit", "parameters_digest"):
            with self.subTest(field=field):
                old = self.record[field]
                self.record[field] = "different"
                with self.assertRaises(ValueError):
                    self.check()
                self.record[field] = old

    def test_scope(self):
        self.record["scope"] = "different"
        with self.assertRaisesRegex(ValueError, "scope_mismatch"):
            self.check()

    def test_parameters(self):
        self.parameters = b"altered"
        with self.assertRaisesRegex(ValueError, "parameter_digest_mismatch"):
            self.check()

    def test_expiry(self):
        self.record["expires_at"] = self.now.isoformat()
        with self.assertRaisesRegex(ValueError, "authorization_not_current"):
            self.check()

    def test_future(self):
        self.record["issued_at"] = "2026-01-03T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "authorization_not_current"):
            self.check()

    def test_decisions(self):
        for decision in ("denied", "revoked"):
            self.record["decision"] = decision
            with self.assertRaisesRegex(ValueError, "approval_required"):
                self.check()

    def test_identity(self):
        for field, value in (("identity_type", "agent"), ("status", "revoked"),
                             ("key_purpose", "authentication"), ("identity_id", "other")):
            with self.subTest(field=field):
                old = self.entry[field]
                self.entry[field] = value
                with self.assertRaisesRegex(ValueError, "unique_active_human_key_required"):
                    self.check()
                self.entry[field] = old

    def test_self_authorization(self):
        self.execution["executor_identity"] = "human"
        with self.assertRaisesRegex(ValueError, "self_authorization"):
            self.check()

    def test_combined_candidate(self):
        from trust import fingerprint, signer_line
        from datetime import timedelta
        self.assertNotEqual(os.geteuid(), 0)
        with tempfile.TemporaryDirectory(prefix="backlabel-combined-") as directory:
            root = Path(directory)
            def run(*args):
                subprocess.run(["/usr/bin/ssh-keygen", *map(str, args)], check=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            key, other = root / "key", root / "other"
            for path in (key, other):
                run("-t", "ed25519", "-N", "", "-f", path)
            self.entry["public_key"] = " ".join((root / "key.pub").read_text().split()[:2])
            self.entry["fingerprint"] = fingerprint(self.entry["public_key"])
            now = datetime.now(timezone.utc)
            self.record["issued_at"] = (now - timedelta(minutes=1)).isoformat()
            self.record["expires_at"] = (now + timedelta(minutes=5)).isoformat()
            payload = json.dumps(self.record).encode()
            record = root / "record"
            record.write_bytes(payload)
            run("-Y", "sign", "-f", key, "-n", "backlabel.authorization", record)
            allowed, revoked = root / "allowed", root / "revoked"
            allowed.write_text(signer_line(self.entry) + "\n")
            run("-k", "-f", revoked, root / "other.pub")
            def verify(data):
                return verify_candidate(data, root / "record.sig", self.execution,
                                        self.registry, "synthetic", self.parameters,
                                        allowed, revoked)
            self.assertEqual(verify(payload), self.record)
            with self.assertRaisesRegex(ValueError, "signature_rejected"):
                verify(payload + b" ")
            allowed.write_text("wrong")
            with self.assertRaisesRegex(ValueError, "signer_registry_mismatch"):
                verify(payload)

    def test_native(self):
        if os.geteuid() == 0:
            self.fail("Run isolated key tests as a non-root user")
        with tempfile.TemporaryDirectory(prefix="backlabel-authority-") as directory:
            root = Path(directory)
            def run(*args):
                subprocess.run(["/usr/bin/ssh-keygen", *map(str, args)],
                               check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            key, other = root / "key", root / "other"
            for path in (key, other):
                run("-t", "ed25519", "-N", "", "-f", path)
            record = root / "record"
            record.write_bytes(b"synthetic signed bytes")
            run("-Y", "sign", "-f", key, "-n", "backlabel.authorization", record)
            sig = root / "record.sig"
            allowed, revoked = root / "allowed", root / "revoked"
            allowed.write_text('human namespaces="backlabel.authorization" ' +
                               " ".join((root / "key.pub").read_text().split()[:2]) + "\n")
            run("-k", "-f", revoked, root / "other.pub")
            native_verify(record.read_bytes(), sig, "human", allowed, revoked)
            for payload, principal in ((b"altered", "human"), (record.read_bytes(), "other")):
                with self.assertRaisesRegex(ValueError, "signature_rejected"):
                    native_verify(payload, sig, principal, allowed, revoked)
            run("-k", "-u", "-f", revoked, root / "key.pub")
            with self.assertRaisesRegex(ValueError, "signature_rejected"):
                native_verify(record.read_bytes(), sig, "human", allowed, revoked)


if __name__ == "__main__":
    unittest.main(verbosity=2)
