#!/usr/bin/env python3
"""Disposable trust and enrollment tests; never modify live trust."""
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from enrollment import challenge, encode, verify_proof
from trust import candidate_snapshot, fingerprint, allowed_signers_text, check_path, check_candidate_registry


class TrustTests(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.geteuid(), 0, "Run as non-root")
        directory = tempfile.TemporaryDirectory(prefix="backlabel-trust-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.key = self.root / "key"
        self.run_key("-t", "ed25519", "-N", "", "-f", self.key)
        self.public = " ".join((self.root / "key.pub").read_text().split()[:2])
        self.uid = "123e4567-e89b-12d3-a456-426614174000"
        self.instance = {"instance_id": self.uid}
        self.entry = dict(instance_id=self.uid, identity_id=self.uid,
                          identity_type="human", key_id=self.uid, status="active",
                          key_purpose="authorization", public_key=self.public,
                          fingerprint=fingerprint(self.public))
        self.registry = dict(instance_id=self.uid, identities=[self.entry])
        self.now = datetime.now(timezone.utc)

    def run_key(self, *args):
        return subprocess.run(["/usr/bin/ssh-keygen", *map(str, args)], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def test_fingerprint(self):
        native = self.run_key("-lf", self.root / "key.pub").stdout.split()[1]
        self.assertEqual(native, self.entry["fingerprint"])

    def test_registry(self):
        self.assertIn(self.public, allowed_signers_text(self.instance, self.registry))

    def test_wrong_fingerprint(self):
        self.entry["fingerprint"] = "wrong"
        with self.assertRaisesRegex(ValueError, "fingerprint_mismatch"):
            check_candidate_registry(self.instance, self.registry)

    def test_agent_authority(self):
        self.entry["identity_type"] = "agent"
        with self.assertRaisesRegex(ValueError, "human_authorization_only"):
            check_candidate_registry(self.instance, self.registry)

    def test_revoked_excluded(self):
        self.entry["status"] = "revoked"
        self.assertEqual(allowed_signers_text(self.instance, self.registry), "")

    def test_permissions(self):
        path = self.root / "record"
        path.write_text("synthetic")
        path.chmod(0o600)
        check_path(path, 0o600, False, os.getuid(), os.getgid())
        path.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "unexpected_mode"):
            check_path(path, 0o600, False, os.getuid(), os.getgid())
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaisesRegex(ValueError, "unexpected_path_type"):
            check_path(link, 0o600, False, os.getuid(), os.getgid())

    def test_snapshot(self):
        stamp = self.now.isoformat()
        instance = dict(self.instance, schema_version="1.0.0", created_at=stamp,
                        repository_commit="synthetic", repository_source="https://example.invalid/repo")
        self.entry.update(schema_version="1.0.0", enrolled_at=stamp, enrollment_evidence={})
        self.registry.update(schema_version="1.0.0", revision=1, updated_at=stamp)
        allowed = self.root / "allowed"
        allowed.write_text(allowed_signers_text(instance, self.registry))
        krl = self.root / "revoked"
        other = self.root / "other"
        self.run_key("-t", "ed25519", "-N", "", "-f", other)
        self.run_key("-k", "-f", krl, self.root / "other.pub")
        args = (instance, self.registry, allowed, krl, "backlabel.authorization", self.uid)
        self.assertEqual(candidate_snapshot(*args)[0], allowed.read_bytes())
        allowed.write_text("wrong")
        with self.assertRaisesRegex(ValueError, "snapshot_signer_mismatch"):
            candidate_snapshot(*args)
        allowed.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "unsafe_snapshot_file"):
            candidate_snapshot(*args)

    def test_challenge_nonce(self):
        self.assertNotEqual(challenge(self.uid, self.public, self.now)["nonce"],
                            challenge(self.uid, self.public, self.now)["nonce"])

    def test_proof(self):
        record = challenge(self.uid, self.public, self.now)
        payload = encode(record)
        path = self.root / "challenge"
        path.write_bytes(payload)
        self.run_key("-Y", "sign", "-f", self.key, "-n", "backlabel.enrollment", path)
        signature = self.root / "challenge.sig"
        verify_proof(record, payload, self.uid, self.public, signature, self.now)
        with self.assertRaisesRegex(ValueError, "challenge_instance"):
            verify_proof(record, payload, "other", self.public, signature, self.now)
        with self.assertRaisesRegex(ValueError, "challenge_expired"):
            verify_proof(record, payload, self.uid, self.public, signature,
                         self.now + timedelta(seconds=301))
        altered = dict(record, nonce="0" * 64)
        with self.assertRaisesRegex(ValueError, "challenge_mismatch"):
            verify_proof(altered, payload, self.uid, self.public, signature, self.now)
        with self.assertRaisesRegex(ValueError, "proof_rejected"):
            verify_proof(altered, encode(altered), self.uid, self.public, signature, self.now)


if __name__ == "__main__":
    unittest.main(verbosity=2)
