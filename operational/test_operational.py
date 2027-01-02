#!/usr/bin/env python3
"""Real SSHSIG, schemas and durable writes; no live root or Arch dispatch.

The fixture solely substitutes root UID/GID, fixed protected locations, host
readiness and the actual inspection call. It does not mock signature verification,
KRL checks, lock operations, validation, transaction journals or output digests.
"""
import base64
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "identity"))
import gate
import trust_lifecycle as trust
from enrollment import encode
from inspection import bounded_run
from protocol import read_request, decode_bytes
from trust import fingerprint
from validate import validate_record


def uid():
    return str(uuid4())


class OperationalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        config = self.root / "etc-backlabel"
        config.mkdir(mode=0o755)
        self.state, self.trust, self.enroll = self.root / "state", config / "trust", self.root / "enroll"
        for folder in (self.state, self.trust, self.enroll):
            folder.mkdir(mode=0o755 if folder == self.trust else 0o700)
        for name in ("executions", "authorizations", "verifications"):
            (self.root / name).mkdir(mode=0o700)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        real_fstat = os.fstat

        def root_metadata(fd):
            info = real_fstat(fd)
            fields = list(info)
            fields[4] = fields[5] = 0
            return os.stat_result(fields)

        def fixture_directory(path, private=False):
            if path != gate.MODEL.parent:
                assert path.is_relative_to(self.root)
                assert path.is_dir() and not path.is_symlink()
                if private:
                    assert path.stat().st_mode & 0o777 == 0o700

        # No privileged actions in test, even when the real process UID is root.
        for patcher in (patch.object(gate, "STATE", self.state), patch.object(gate, "TRUST", self.trust),
                        patch.object(gate, "INSTALLATION", self.root / "installation.json"),
                        patch.object(trust, "ENROLLMENTS", self.enroll),
                        patch.object(gate.os, "geteuid", return_value=0),
                        patch.object(gate.os, "fstat", side_effect=root_metadata),
                        patch.object(gate, "protected_directory", side_effect=fixture_directory),
                        patch.object(gate, "require_clock"),
                        patch.object(gate, "readiness", return_value={"synthetic_host_test": True})):
            self.stack.enter_context(patcher)
        self.dispatch = self.stack.enter_context(patch("inspection.dispatch_internal", side_effect=self.inspect))
        self.instance = {"schema_version": "1.0.0", "instance_id": uid(),
                         "created_at": (gate.now() - timedelta(minutes=1)).isoformat(),
                         "repository_source": "https://example.invalid/backlabel",
                         "repository_commit": "a" * 40}
        self.human, self.agent, self.verifier, self.other = (uid() for _ in range(4))
        self.keys = {}
        self.proofs = {}
        self.entries = [self.new_key(self.human, "human", "authorization"),
                        self.new_key(self.agent, "agent", "execution"),
                        self.new_key(self.verifier, "human", "verification")]
        self.policy = {"instance_id": self.instance["instance_id"],
                       "repository_commit": self.instance["repository_commit"],
                       "script_sha256": "b" * 64, "executor_identity": self.agent,
                       "executor_uid": 1000}
        (self.root / "installation.json").write_bytes(gate.canonical({
            "repository_commit": self.policy["repository_commit"],
            "files": {"system/inspect.sh": self.policy["script_sha256"]}}))
        (self.root / "installation.json").chmod(0o644)
        self.registry = {"schema_version": "1.0.0", "instance_id": self.instance["instance_id"],
                         "revision": 1, "updated_at": gate.now().isoformat(), "identities": self.entries}
        self.request, self.signature, self.confirmation = self.transaction(self.registry, None)
        self.bootstrap()

    def native(self, *args):
        return subprocess.run(["/usr/bin/ssh-keygen", *map(str, args)], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def sign(self, identity, purpose, payload):
        # Sign exact bytes through stdin; no key material leaves the fixture.
        return subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(self.keys[identity]),
                               "-n", "backlabel." + purpose], input=payload, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def new_key(self, identity, identity_type, purpose):
        key = self.root / uid()
        self.native("-q", "-t", "ed25519", "-N", "", "-f", key)
        self.keys[identity] = key
        pub = " ".join(key.with_suffix(".pub").read_text().split()[:2])
        record = trust.issue_challenge(self.instance["instance_id"], pub)
        entry = {"schema_version": "1.0.0", "identity_id": identity,
                 "instance_id": self.instance["instance_id"], "identity_type": identity_type,
                 "key_id": uid(), "key_purpose": purpose, "public_key": pub,
                 "fingerprint": fingerprint(pub), "status": "active",
                 "enrolled_at": gate.now().isoformat(),
                 "enrollment_evidence": {"challenge_sha256": gate.digest(encode(record))}}
        self.proofs[entry["key_id"]] = {"challenge": record,
                                        "signature": self.sign(identity, "enrollment", encode(record))}
        return entry

    def transaction(self, registry, human):
        payload = gate.canonical({"transaction_id": uid(), "instance": self.instance,
            "policy": self.policy, "registry": registry, "authorizer_identity": human,
            "issued_at": (gate.now() - timedelta(seconds=1)).isoformat(),
            "expires_at": (gate.now() + timedelta(minutes=2)).isoformat()})
        signature = self.sign(human, "authorization", payload) if human else b""
        from validate_authority import decode_record
        confirmation = "APPROVE " + decode_record(payload)["transaction_id"] + " " + gate.digest(payload)
        return payload, signature, confirmation

    def bootstrap(self):
        trust.apply_transaction(self.request, self.signature, self.proofs, self.confirmation)

    def inspect(self, procedure, operation, sha, guard):
        guard()
        return {"exit_status": 0, "termination": "exited", "stdout": b"synthetic stdout",
                "stderr": b"", "script_sha256": sha}

    def approval(self, **changes):
        record = {"schema_version": "1.0.0", "instance_id": self.instance["instance_id"],
                  "execution_id": uid(), "authorization_id": uid(),
                  "procedure_id": "system.01", "operation": "inspect",
                  "repository_commit": self.policy["repository_commit"],
                  "scope": gate.SCOPE, "parameters_digest": "sha256:" + gate.digest(gate.policy_parameters(self.policy)),
                  "authorizer_identity": self.human, "decision": "approved",
                  "issued_at": (gate.now() - timedelta(seconds=1)).isoformat(),
                  "expires_at": (gate.now() + timedelta(minutes=2)).isoformat(),
                  "authorization_evidence": {}}
        record.update(changes)
        return record

    def execute(self, approval=None, human=None, agent=None, caller=1000):
        approval = approval or self.approval()
        payload = gate.canonical(approval)
        return gate.execute_reviewed(payload, self.sign(human or self.human, "authorization", payload),
                                    self.sign(agent or self.agent, "execution", payload), caller)

    def verification(self, eid, **changes):
        evidence = gate.get_record("evidence-" + eid)
        result = {"schema_version": "1.0.0", "instance_id": self.instance["instance_id"],
                  "execution_id": eid, "verification_id": uid(), "procedure_id": "system.01",
                  "operation": "inspect", "repository_commit": self.policy["repository_commit"],
                  "verifier_identity": self.verifier, "verified_at": gate.now().isoformat(),
                  "outcome": "passed", "unresolved_findings": [],
                  "conditions": [{"condition": "inspection_evidence_reviewed", "outcome": "passed",
                                  "evidence": {"sha256": gate.digest(gate.canonical(evidence))}}]}
        result.update(changes)
        return result

    def complete(self, record, signer=None):
        payload = gate.canonical(record)
        return gate.verify_reviewed(payload, self.sign(signer or self.verifier, "verification", payload), 1000)

    def test_end_to_end_and_replay(self):
        approval = self.approval()
        result = self.execute(approval)
        eid = result["execution_id"]
        self.assertEqual(result["state"], "verifying")
        record = gate.get_record("execution-" + eid)
        validate_record("execution", record)
        self.assertEqual([x["to_state"] for x in record["transition_history"]],
                         ["assessing", "authorized", "executing", "verifying"])
        self.assertEqual(self.complete(self.verification(eid))["state"], "completed")
        validate_record("execution", gate.get_record("execution-" + eid))
        with self.assertRaisesRegex(ValueError, "authorization_replayed"):
            self.execute(approval)
        with self.assertRaisesRegex(ValueError, "verification_state_required"):
            self.complete(self.verification(eid))
        self.dispatch.assert_called_once()

    def test_wrong_uid_and_wrong_key(self):
        with self.assertRaisesRegex(ValueError, "executor_uid_mismatch"):
            self.execute(caller=1001)
        with self.assertRaisesRegex(ValueError, "signature_rejected"):
            self.execute(human=self.verifier)
        with self.assertRaisesRegex(ValueError, "signature_rejected"):
            self.execute(agent=self.human)
        self.dispatch.assert_not_called()

    def test_expired_denied_and_wrong_digest(self):
        for changes in ({"expires_at": (gate.now() - timedelta(seconds=1)).isoformat()},
                        {"decision": "denied"}, {"parameters_digest": "sha256:wrong"}):
            with self.assertRaises(ValueError):
                self.execute(self.approval(**changes))
        self.dispatch.assert_not_called()

    def test_authorization_revocation(self):
        approval = self.approval()
        payload = gate.canonical({**approval, "decision": "revoked"})
        gate.revoke_approval(payload, self.sign(self.human, "authorization", payload))
        with self.assertRaisesRegex(ValueError, "authorization_revoked"):
            self.execute(approval)
        self.dispatch.assert_not_called()

    def test_output_tampering_and_wrong_verifier(self):
        eid = self.execute()["execution_id"]
        with self.assertRaisesRegex(ValueError, "independent_verifier_required"):
            self.complete(self.verification(eid, verifier_identity=self.human), self.human)
        with self.assertRaisesRegex(ValueError, "signature_rejected"):
            self.complete(self.verification(eid), self.human)
        (self.state / ("stdout-" + eid)).write_bytes(b"tamper")
        with self.assertRaisesRegex(ValueError, "output_digest_mismatch"):
            self.complete(self.verification(eid))

    def test_failed_dispatch(self):
        self.dispatch.side_effect = lambda *a: {"exit_status": -9, "termination": "output_limit",
            "stdout": b"partial", "stderr": b"", "script_sha256": self.policy["script_sha256"]}
        result = self.execute()
        self.assertEqual(result["state"], "failed")
        with self.assertRaisesRegex(ValueError, "verification_state_required"):
            self.complete(self.verification(result["execution_id"]))

    def test_pending_verification_is_blocked(self):
        eid = self.execute()["execution_id"]
        record = self.verification(eid, outcome="pending", unresolved_findings=["review required"])
        record["conditions"][0]["outcome"] = "pending"
        self.assertEqual(self.complete(record)["state"], "blocked")

    def test_shared_lock_and_interruption(self):
        with gate.locked_state():
            with self.assertRaises(BlockingIOError):
                trust.issue_challenge(self.instance["instance_id"], self.entries[0]["public_key"])
        approval = self.approval()
        original = gate.create_record
        def fail_on_output(directory, name, data):
            if name.startswith("stdout-"):
                raise OSError("injected failure")
            original(directory, name, data)
        with patch.object(gate, "create_record", side_effect=fail_on_output):
            with self.assertRaises(OSError):
                self.execute(approval)
        with self.assertRaisesRegex(ValueError, "interrupted_operation"):
            self.execute()
        marker = (self.state / "pending").read_bytes()
        gate.recover_execution("ABANDON " + approval["execution_id"] + " " + gate.digest(marker))
        self.assertEqual(gate.get_record("execution-" + approval["execution_id"])["state"], "blocked")
        with self.assertRaisesRegex(ValueError, "authorization_replayed"):
            self.execute(approval)

    def test_invalid_confirmation_and_revision(self):
        registry = {**self.registry, "revision": 3, "updated_at": gate.now().isoformat()}
        payload, signature, confirmation = self.transaction(registry, self.human)
        with self.assertRaisesRegex(ValueError, "human_confirmation_required"):
            trust.apply_transaction(payload, signature, {}, "WRONG")
        with self.assertRaisesRegex(ValueError, "revision_sequence"):
            trust.apply_transaction(payload, signature, {}, confirmation)

    def test_rotation_and_revocation(self):
        new = self.new_key(self.other, "human", "authorization")
        retired = [{**entry, "status": "revoked"} if entry["identity_id"] == self.human else entry
                   for entry in self.entries]
        registry = {**self.registry, "revision": 2, "updated_at": gate.now().isoformat(),
                    "identities": retired + [new]}
        payload, signature, confirmation = self.transaction(registry, self.human)
        trust.apply_transaction(payload, signature, {new["key_id"]: self.proofs[new["key_id"]]}, confirmation)
        with self.assertRaisesRegex(ValueError, "unique_active_human_key_required"):
            self.execute()
        self.assertEqual(self.execute(self.approval(authorizer_identity=self.other), human=self.other)["state"],
                         "verifying")
        stale = {**registry, "revision": 3, "updated_at": gate.now().isoformat(),
                 "identities": self.entries + [new]}
        payload, signature, confirmation = self.transaction(stale, self.other)
        with self.assertRaisesRegex(ValueError, "key_reactivation"):
            trust.apply_transaction(payload, signature, {}, confirmation)

    def test_executor_replacement_preserves_historical_verification(self):
        eid = self.execute()["execution_id"]
        replacement = self.new_key(self.other, "agent", "execution")
        registry = {**self.registry, "revision": 2, "updated_at": gate.now().isoformat(),
                    "identities": [{**e, "status": "revoked"} if e["identity_id"] == self.agent else e
                                   for e in self.entries] + [replacement]}
        self.policy = {**self.policy, "executor_identity": self.other}
        payload, signature, confirmation = self.transaction(registry, self.human)
        trust.apply_transaction(payload, signature,
            {replacement["key_id"]: self.proofs[replacement["key_id"]]}, confirmation)
        self.assertEqual(self.complete(self.verification(eid))["state"], "completed")
        with self.assertRaisesRegex(ValueError, "signature_rejected"):
            self.execute()
        self.assertEqual(self.execute(agent=self.other)["state"], "verifying")

    def test_trust_interruption_roll_forward(self):
        registry = {**self.registry, "revision": 2, "updated_at": gate.now().isoformat()}
        payload, signature, confirmation = self.transaction(registry, self.human)
        original = gate.atomic_record
        def interrupt(directory, name, data, mode=0o600):
            if directory == self.trust and name == "identities.json":
                raise OSError("injected failure")
            original(directory, name, data, mode)
        with patch.object(gate, "atomic_record", side_effect=interrupt):
            with self.assertRaises(OSError):
                trust.apply_transaction(payload, signature, {}, confirmation)
        with self.assertRaisesRegex(ValueError, "trust_update_pending"):
            self.execute()
        from validate_authority import decode_record
        tid = decode_record(payload)["transaction_id"]
        with self.assertRaisesRegex(ValueError, "human_confirmation_required"):
            trust.recover_transaction("WRONG")
        trust.recover_transaction("RECOVER " + tid)
        self.assertEqual(gate.load_trust()[2]["revision"], 2)
        self.assertEqual(self.execute()["state"], "verifying")

    def test_installation_commit_mismatch(self):
        (self.root / "installation.json").write_bytes(gate.canonical({
            "repository_commit": "f" * 40, "files": {"system/inspect.sh": "b" * 64}}))
        with self.assertRaisesRegex(ValueError, "installation_policy_binding"):
            self.execute()
        self.dispatch.assert_not_called()

    def test_consumed_challenge_and_invalid_proof(self):
        stage = self.enroll / "test-stage"
        stage.mkdir(mode=0o700)
        entry = self.entries[0]
        with self.assertRaisesRegex(ValueError, "challenge_replayed"):
            trust.validate_proofs(self.instance, [entry], {entry["key_id"]: self.proofs[entry["key_id"]]}, stage)
        new = self.new_key(self.other, "human", "verification")
        proof = self.proofs[new["key_id"]]
        invalid = {**proof, "signature": self.sign(self.human, "enrollment", encode(proof["challenge"]))}
        with self.assertRaisesRegex(ValueError, "proof_rejected"):
            trust.validate_proofs(self.instance, [new], {new["key_id"]: invalid}, stage)

    def test_verification_id_replay_across_executions(self):
        first = self.execute()["execution_id"]
        passed = self.verification(first)
        self.complete(passed)
        second = self.execute()["execution_id"]
        with self.assertRaisesRegex(ValueError, "verification_replayed"):
            self.complete(self.verification(second, verification_id=passed["verification_id"]))

    def test_failed_or_unresolved_review_cannot_complete(self):
        eid = self.execute()["execution_id"]
        with self.assertRaisesRegex(ValueError, "verification_not_passed"):
            self.complete(self.verification(eid, unresolved_findings=["unresolved"]))
        record = self.verification(eid, outcome="failed", unresolved_findings=["inspection gap"])
        record["conditions"][0]["outcome"] = "failed"
        self.assertEqual(self.complete(record)["state"], "failed")

    def test_unsafe_record_mode_and_symlink(self):
        path = self.trust / "allowed_signers"
        path.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "unsafe_record"):
            self.execute()
        path.chmod(0o644)
        path.rename(self.trust / "backup")
        path.symlink_to(self.trust / "backup")
        with self.assertRaises(OSError):
            self.execute()
        self.dispatch.assert_not_called()

    def test_execution_id_replay_distinct_approval(self):
        first = self.execute()
        with self.assertRaisesRegex(ValueError, "execution_replayed"):
            self.execute(self.approval(execution_id=first["execution_id"]))

    def test_allowed_signers_tampering(self):
        (self.trust / "allowed_signers").write_bytes(b"invalid")
        with self.assertRaisesRegex(ValueError, "signer_registry_mismatch"):
            self.execute()
        self.dispatch.assert_not_called()

    def test_enrollment_replay(self):
        candidate = {**self.entries[0], "key_id": uid(), "identity_id": self.other}
        registry = {**self.registry, "revision": 2, "updated_at": gate.now().isoformat(),
                    "identities": self.entries + [candidate]}
        payload, signature, confirmation = self.transaction(registry, self.human)
        with self.assertRaisesRegex(ValueError, "duplicate_key_material|duplicate_public_key"):
            trust.apply_transaction(payload, signature,
                  {candidate["key_id"]: self.proofs[self.entries[0]["key_id"]]}, confirmation)


class BoundaryTests(unittest.TestCase):
    def test_bounded_both_streams(self):
        result = bounded_run(["/usr/bin/bash", "--noprofile", "--norc", "-s"],
                             b"printf a; printf b >&2", limit=2, timeout=2)
        self.assertEqual((result["stdout"], result["stderr"], result["termination"]), (b"a", b"b", "exited"))

    def test_output_limit(self):
        for script in (b"printf 12345", b"printf 12345 >&2"):
            result = bounded_run(["/usr/bin/bash", "--noprofile", "--norc", "-s"],
                                 script, limit=4, timeout=2)
            self.assertEqual(result["termination"], "output_limit")
            self.assertLessEqual(len(result["stdout"]), 4)
            self.assertLessEqual(len(result["stderr"]), 4)

    def test_timeout(self):
        started = time.monotonic()
        result = bounded_run(["/usr/bin/bash", "--noprofile", "--norc", "-s"], b"sleep 10", timeout=0.1)
        self.assertEqual(result["termination"], "timeout")
        self.assertLess(time.monotonic() - started, 3)

    def test_strict_request(self):
        self.assertEqual(decode_bytes(base64.b64encode(b"abc").decode()), b"abc")
        for payload in (b'{"a":1,"a":2}', b'[]', b'{"a":NaN}'):
            with self.assertRaises(ValueError):
                read_request(io.BytesIO(payload))
        with self.assertRaises(ValueError):
            decode_bytes("!!!")

    def test_installation_manifest_integrity(self):
        import launch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("operational", "identity", "schemas", "system"):
                (root / name).mkdir()
            (root / "backlabel.json").write_bytes(b"fixture")
            (root / "system" / "inspect.sh").write_bytes(b"fixture script")
            manifest = {"repository_commit": "a" * 40,
                        "files": {"backlabel.json": gate.digest(b"fixture"),
                                  "system/inspect.sh": gate.digest(b"fixture script")}}
            (root / "installation.json").write_bytes(gate.canonical(manifest))
            # Ownership enforcement is separately assessed on a real installed
            # tree. Exercise manifest membership and exact byte binding here.
            with patch.object(launch, "checked"):
                self.assertEqual(launch.check_manifest(root), manifest)
                (root / "system" / "inspect.sh").write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "installation_digest"):
                    launch.check_manifest(root)
                (root / "system" / "extra").write_bytes(b"unexpected")
                with self.assertRaisesRegex(ValueError, "installation_file_set"):
                    launch.check_manifest(root)

    def test_checkout_entrypoints_reject(self):
        for filename in ("broker.py", "admin.py"):
            script = Path(__file__).with_name(filename)
            result = subprocess.run([sys.executable, "-IB", str(script)], input=b"{}",
                                    capture_output=True, timeout=2)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"BLOCKED", result.stderr)


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("BLOCKED: tests must run as nonroot")
    unittest.main(verbosity=2)
