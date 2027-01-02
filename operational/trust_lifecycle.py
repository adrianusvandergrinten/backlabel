"""Administrative trust transactions. Never grant the execution account access."""
import os
import subprocess
import tempfile
from pathlib import Path
from datetime import timedelta
from uuid import uuid4

import gate
from gate import canonical, digest, identifier, require, now
from inspection import ENVIRONMENT, LIMIT
from validate import validate_record
from validate_authority import decode_record
from validate_semantics import instant
from trust import check_candidate_registry, allowed_signers_text, fingerprint
from enrollment import challenge, encode, verify_proof

ENROLLMENTS = Path("/var/lib/backlabel/enrollments")
FILES = ("instance.json", "operational-policy.json", "identities.json",
         "allowed_signers", "revoked_keys")


def target(name):
    if name == "instance.json":
        return gate.STATE.parent / name, 0o600
    return gate.TRUST / name, 0o644


def native(args):
    return subprocess.run(["/usr/bin/ssh-keygen", *map(str, args)], cwd="/",
                          env=ENVIRONMENT, capture_output=True, timeout=15, check=False)


def registry_profile(instance, registry):
    validate_record("instance", instance)
    validate_record("identity-registry", registry)
    identifier(instance["instance_id"])
    check_candidate_registry(instance, registry)
    require(0 < len(registry["identities"]) <= 64, "registry_size")
    updated = instant(registry["updated_at"])
    require(instant(instance["created_at"]) <= updated <= now(), "registry_time")
    active = set()
    for entry in registry["identities"]:
        identifier(entry["identity_id"])
        identifier(entry["key_id"])
        purposes = {"authorization": {"human"}, "execution": {"agent", "human"},
                    "verification": {"agent", "human"}, "instance": {"instance"}}
        require(entry["identity_type"] in purposes.get(entry["key_purpose"], set()),
                "unsupported_purpose")
        require(instant(instance["created_at"]) <= instant(entry["enrolled_at"]) <= updated,
                "enrollment_time")
        # Only non-confidential references may appear in the readable registry.
        require(set(entry["enrollment_evidence"]) == {"challenge_sha256"}
                and isinstance(entry["enrollment_evidence"]["challenge_sha256"], str)
                and len(entry["enrollment_evidence"]["challenge_sha256"]) == 64
                and all(c in "0123456789abcdef" for c in entry["enrollment_evidence"]["challenge_sha256"]),
                "enrollment_reference")
        if entry["status"] == "active":
            pair = entry["identity_id"], entry["key_purpose"]
            require(pair not in active, "ambiguous_active_key")
            active.add(pair)


def check_snapshot(instance, registry, signers, krl):
    registry_profile(instance, registry)
    require(signers == allowed_signers_text(instance, registry).encode(), "signer_registry_mismatch")
    require(krl.startswith(b"SSHKRL\n\0"), "krl_format")
    with tempfile.TemporaryDirectory(dir=gate.STATE) as directory:
        root = Path(directory)
        (root / "krl").write_bytes(krl)
        require(native(["-Q", "-l", "-f", root / "krl"]).returncode == 0, "krl_invalid")
        # Query every registry key; do not treat arbitrary nonzero as revocation.
        for entry in registry["identities"]:
            (root / "pub").write_text(entry["public_key"] + "\n", encoding="ascii")
            result = native(["-Q", "-f", root / "krl", root / "pub"])
            revoked = result.returncode == 1 and b"REVOKED" in result.stdout
            require((revoked if entry["status"] == "revoked" else result.returncode == 0),
                    "krl_registry_mismatch")


def generate_krl(registry, previous_krl=None):
    with tempfile.TemporaryDirectory(dir=gate.STATE) as directory:
        root = Path(directory)
        (root / "keys").write_text("".join(e["public_key"] + "\n"
            for e in registry["identities"] if e["status"] == "revoked"), encoding="ascii")
        if previous_krl is not None:
            (root / "krl").write_bytes(previous_krl)
        result = native(["-k", *([] if previous_krl is None else ["-u"]),
                         "-f", root / "krl", root / "keys"])
        require(result.returncode == 0, "krl_generation_failed")
        return (root / "krl").read_bytes()


def policy_binding(instance, policy, registry):
    gate.policy_parameters(policy)
    gate.require_install_policy(policy)
    for field in ("instance_id", "repository_commit"):
        require(policy[field] == instance[field], "policy_instance_binding")
    require(gate.eligible(registry, policy["executor_identity"], "execution")["identity_type"]
            in ("agent", "human"), "executor_identity_type")
    humans = {e["identity_id"] for e in registry["identities"] if e["status"] == "active"
              and e["identity_type"] == "human" and e["key_purpose"] == "authorization"}
    verifiers = {e["identity_id"] for e in registry["identities"] if e["status"] == "active"
                 and e["key_purpose"] == "verification"}
    require(any(h != v and h != policy["executor_identity"] and v != policy["executor_identity"]
                for h in humans for v in verifiers),
            "independent_authority_and_verifier_required")


def issue_challenge(instance_id, public_key):
    with gate.locked_state():
        gate.require_clock()
        gate.protected_directory(ENROLLMENTS, private=True)
        record = challenge(instance_id, public_key, now())
        gate.create_record(ENROLLMENTS, "issued-" + record["nonce"], encode(record))
        return record


def registry_changes(old, new):
    """Append keys; status changes are one-way, never delete history or revive a key."""
    if old is None:
        require(new["revision"] == 1, "initial_revision")
        return new["identities"]
    require(new["revision"] == old["revision"] + 1 and
            instant(new["updated_at"]) > instant(old["updated_at"]), "revision_sequence")
    old_keys = {e["key_id"]: e for e in old["identities"]}
    new_keys = {e["key_id"]: e for e in new["identities"]}
    require(old_keys.keys() <= new_keys.keys(), "key_history_removal")
    statuses = {"active": {"active", "retired", "revoked"},
                "retired": {"retired", "revoked"}, "revoked": {"revoked"}}
    for key, entry in old_keys.items():
        replacement = new_keys[key]
        require({k: v for k, v in entry.items() if k != "status"} ==
                {k: v for k, v in replacement.items() if k != "status"}, "immutable_key_history")
        require(replacement["status"] in statuses[entry["status"]], "key_reactivation")
    return [entry for key, entry in new_keys.items() if key not in old_keys]


def validate_proofs(instance, additions, proofs, stage):
    require(set(proofs) == {e["key_id"] for e in additions}, "proof_coverage")
    nonces = set()
    for entry in additions:
        require(entry["status"] == "active", "new_key_not_active")
        proof = proofs[entry["key_id"]]
        require(set(proof) == {"challenge", "signature"}, "proof_fields")
        record, signature = proof["challenge"], proof["signature"]
        nonce = record["nonce"]
        require(isinstance(nonce, str) and len(nonce) == 64
                and all(c in "0123456789abcdef" for c in nonce), "challenge_nonce")
        require(nonce not in nonces and not gate.present(ENROLLMENTS / ("used-" + nonce)),
                "challenge_replayed")
        issued = gate.protected_read(ENROLLMENTS / ("issued-" + nonce), 0o600)
        require(digest(issued) == entry["enrollment_evidence"]["challenge_sha256"],
                "challenge_reference")
        expires = instant(decode_record(issued)["expires_at"])
        require(expires - timedelta(seconds=300) <= instant(entry["enrolled_at"]) <= expires,
                "enrollment_time")
        gate.create_record(stage, "proof-" + nonce, signature)
        verify_proof(record, issued, instance["instance_id"], entry["public_key"],
                     stage / ("proof-" + nonce), now())
        gate.create_record(stage, "challenge-" + nonce, issued)
        nonces.add(nonce)
    return sorted(nonces)


def apply_transaction(payload, signature, proofs, confirmation):
    """Root-only trusted administration. Existing authority signs the exact change.

    Bootstrap requires an explicit local administrative decision instead of a
    signature from an as-yet nonexistent authority. Proof alone is never approval.
    """
    with gate.locked_state():
        gate.require_clock()
        gate.protected_directory(ENROLLMENTS, private=True)
        gate.check_trust_layout()
        request = decode_record(payload)
        require(set(request) == {"transaction_id", "instance", "policy", "registry",
                                "authorizer_identity", "issued_at", "expires_at"}, "transaction_fields")
        tid = identifier(request["transaction_id"])
        require(instant(request["issued_at"]) <= now() < instant(request["expires_at"]),
                "transaction_not_current")
        require((instant(request["expires_at"]) - instant(request["issued_at"])).total_seconds() <= 300,
                "transaction_lifetime")
        require(confirmation == "APPROVE " + tid + " " + digest(payload), "human_confirmation_required")
        instance, policy, registry = (request[x] for x in ("instance", "policy", "registry"))
        registry_profile(instance, registry)
        policy_binding(instance, policy, registry)
        existing = [gate.present(target(name)[0]) for name in FILES]
        require(all(existing) or not any(existing), "incomplete_existing_trust")
        previous = {}
        old = None
        old_krl = None
        if all(existing):
            old_policy, old_instance, old, old_krl = gate.load_trust()
            # This profile supports key lifecycle and executor replacement, not
            # in-place instance/repository migrations or a change of trusted origin.
            require(instance == old_instance, "instance_migration_not_supported")
            require(policy["script_sha256"] == old_policy["script_sha256"], "script_migration_not_supported")
            gate.verify_signature(payload, signature, old, old_krl,
                                  request["authorizer_identity"], "authorization", "human")
            previous = {name: gate.protected_read(*target(name)) for name in FILES}
        else:
            require(request["authorizer_identity"] is None and signature == b"", "bootstrap_form")
        additions = registry_changes(old, registry)
        stage = ENROLLMENTS / ("transaction-" + tid)
        stage.mkdir(mode=0o700)
        gate.sync_directory(ENROLLMENTS)
        gate.create_record(stage, "request", payload)
        gate.create_record(stage, "authority-signature", signature)
        gate.create_record(stage, "administrative-approval", confirmation.encode() + b"\n")
        nonces = validate_proofs(instance, additions, proofs, stage)
        signers = allowed_signers_text(instance, registry).encode()
        krl = generate_krl(registry, old_krl)
        check_snapshot(instance, registry, signers, krl)
        candidate = dict(zip(FILES, (canonical(instance), canonical(policy), canonical(registry),
                                    signers, krl)))
        for index, name in enumerate(FILES):
            if name in previous:
                gate.create_record(stage, "previous-" + str(index), previous[name])
            gate.create_record(stage, "candidate-" + str(index), candidate[name])
        marker = {"transaction_id": tid, "candidate_sha256": [digest(candidate[n]) for n in FILES],
                  "nonces": nonces, "request_sha256": digest(payload)}
        require(instant(request["expires_at"]) > now(), "transaction_expired")
        # Ensure all proof lifetimes are still current before durable authorization.
        for nonce in nonces:
            proof = decode_record(gate.protected_read(stage / ("challenge-" + nonce), 0o600))
            require(instant(proof["expires_at"]) > now(), "challenge_expired")
        gate.atomic_record(gate.TRUST, "pending-update", canonical(marker), 0o600)
        finish_transaction(marker)
        return {"transaction_id": tid, "revision": registry["revision"]}


def finish_transaction(marker):
    """Roll forward only the exact, already approved staged bytes under shared lock."""
    tid = identifier(marker["transaction_id"])
    stage = ENROLLMENTS / ("transaction-" + tid)
    gate.protected_directory(stage, private=True)
    require(digest(gate.protected_read(stage / "request", 0o600)) == marker["request_sha256"],
            "transaction_integrity")
    data = [gate.protected_read(stage / ("candidate-" + str(i)), 0o600) for i in range(len(FILES))]
    require([digest(item) for item in data] == marker["candidate_sha256"], "candidate_integrity")
    instance, policy, registry = map(decode_record, data[:3])
    policy_binding(instance, policy, registry)
    check_snapshot(instance, registry, data[3], data[4])
    for nonce in marker["nonces"]:
        require(len(nonce) == 64 and all(c in "0123456789abcdef" for c in nonce), "challenge_nonce")
        name = "used-" + nonce
        binding = canonical({"transaction_id": tid})
        if gate.present(ENROLLMENTS / name):
            require(gate.protected_read(ENROLLMENTS / name, 0o600) == binding, "challenge_replayed")
        else:
            gate.atomic_record(ENROLLMENTS, name, binding)
    for name, value in zip(FILES, data):
        path, mode = target(name)
        gate.atomic_record(path.parent, path.name, value, mode)
    for name, value in zip(FILES, data):
        require(gate.protected_read(*target(name)) == value, "activation_integrity")
    gate.clear_marker(gate.TRUST / "pending-update")


def recover_transaction(confirmation):
    with gate.locked_state(recovery=True):
        require(not gate.present(gate.STATE / "pending"), "interrupted_operation")
        marker = decode_record(gate.protected_read(gate.TRUST / "pending-update", 0o600))
        require(confirmation == "RECOVER " + marker["transaction_id"], "human_confirmation_required")
        finish_transaction(marker)
        return {"transaction_id": marker["transaction_id"], "recovered": True}
