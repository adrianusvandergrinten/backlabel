#!/usr/bin/env python3
"""Candidate protected gate. No live CLI or installation interface."""
import hashlib
import json
import os
import re
import stat
import tempfile
import fcntl
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from inspection import require, PROCEDURE, OPERATION

TRUST = Path("/etc/backlabel/trust")
STATE = Path("/var/lib/backlabel/operational")
SCOPE = "read_only_system_inspection"
LIMIT = 1048576


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(record):
    return json.dumps(record, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode() + b"\n"


def identifier(value):
    require(str(UUID(value)) == value, "canonical_uuid")
    return value


def protected_directory(path, private=False):
    require(path.is_absolute(), "absolute_path_required")
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022, "unsafe_directory")
    if private:
        require(stat.S_IMODE(path.stat().st_mode) == 0o700, "private_directory")


def protected_read(path):
    protected_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and info.st_nlink == 1 and not info.st_mode & 0o022,
                "unsafe_record")
        data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT, "record_size")
    return data


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_record(directory, name, data):
    """Exclusive durable creation. Partial writes block reuse, never roll back."""
    require(re.fullmatch(r"[a-z0-9-]+", name) is not None, "record_name")
    fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(directory)


@contextmanager
def locked_state():
    require(os.geteuid() == 0, "root_broker_required")
    protected_directory(STATE, private=True)
    fd = os.open(STATE / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                "unsafe_lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        require(not (STATE / "pending").exists(), "interrupted_operation")
        yield
    finally:
        os.close(fd)


def policy_parameters(policy):
    require(set(policy) == {"instance_id", "repository_commit", "executor_identity",
                           "script_sha256"}, "policy_fields")
    identifier(policy["instance_id"])
    identifier(policy["executor_identity"])
    require(re.fullmatch(r"[0-9a-f]{40}", policy["repository_commit"]) is not None,
            "commit_digest")
    require(re.fullmatch(r"[0-9a-f]{64}", policy["script_sha256"]) is not None,
            "script_digest")
    return canonical({"procedure_id": PROCEDURE, "operation": OPERATION,
                      "script_sha256": policy["script_sha256"]})


def approval_binding(approval, policy):
    parameters = policy_parameters(policy)
    for field in ("instance_id", "repository_commit"):
        require(approval[field] == policy[field], "binding_" + field)
    require(approval["procedure_id"] == PROCEDURE and approval["operation"] == OPERATION,
            "operation_not_allowed")
    require(approval["scope"] == SCOPE, "scope_mismatch")
    require(approval["parameters_digest"] == "sha256:" + digest(parameters),
            "parameter_digest_mismatch")
    for field in ("authorization_id", "execution_id", "authorizer_identity"):
        identifier(approval[field])
    require(approval["authorizer_identity"] != policy["executor_identity"],
            "self_authorization")
    return parameters


def verification_binding(verification, approval, policy, evidence):
    for field in ("instance_id", "execution_id", "procedure_id", "operation",
                  "repository_commit"):
        require(verification[field] == approval[field], "binding_" + field)
    identifier(verification["verification_id"])
    identifier(verification["verifier_identity"])
    require(verification["verifier_identity"] not in
            (policy["executor_identity"], approval["authorizer_identity"]),
            "independent_verifier_required")
    require(evidence["exit_status"] == 0, "inspection_failed")
    require(verification["outcome"] == "passed" and not verification["unresolved_findings"],
            "verification_not_passed")
    require(verification["conditions"] == [{"condition": "inspection_evidence_reviewed",
            "outcome": "passed", "evidence": {"sha256": digest(canonical(evidence))}}],
            "evidence_binding")


def load_trust():
    from validate_authority import decode_record
    from validate import validate_record
    from trust import check_candidate_registry
    require(not (TRUST / "pending-update").exists(), "trust_update_pending")
    policy = decode_record(protected_read(TRUST / "operational-policy.json"))
    policy_parameters(policy)
    instance = decode_record(protected_read(TRUST / "instance.json"))
    registry = decode_record(protected_read(TRUST / "identities.json"))
    validate_record("instance", instance)
    validate_record("identity-registry", registry)
    check_candidate_registry(instance, registry)
    for field in ("instance_id", "repository_commit"):
        require(instance[field] == policy[field], "policy_instance_binding")
    krl = protected_read(TRUST / "revoked_keys")
    require(krl.startswith(b"SSHKRL\n\0"), "krl_format")
    return policy, instance, registry, krl


@contextmanager
def signer_snapshot(registry, principal, purpose, signature, krl):
    from trust import fingerprint
    entries = [e for e in registry["identities"] if e["identity_id"] == principal
               and e["status"] == "active" and e["key_purpose"] == purpose]
    require(len(entries) == 1, "unique_active_signer")
    entry = entries[0]
    require(fingerprint(entry["public_key"]) == entry["fingerprint"], "fingerprint")
    namespace = "backlabel." + purpose
    line = (principal + ' namespaces="' + namespace + '" '
            + " ".join(entry["public_key"].split()) + "\n").encode()
    with tempfile.TemporaryDirectory(dir=STATE) as directory:
        root = Path(directory)
        for name, data in (("allowed", line), ("revoked", krl), ("signature", signature)):
            create_record(root, name, data)
        yield root / "allowed", root / "revoked", root / "signature"


def prepare_authorization(payload, signature, policy, instance, registry, krl):
    from validate_authority import decode_record, check_candidate, native_verify
    from validate import validate_record
    approval = decode_record(payload)
    validate_record("authorization", approval)
    parameters = approval_binding(approval, policy)
    execution = {**approval, "executor_identity": policy["executor_identity"]}
    check_candidate(approval, execution, registry, SCOPE, parameters,
                    datetime.now(timezone.utc))
    with signer_snapshot(registry, approval["authorizer_identity"], "authorization",
                         signature, krl) as (allowed, revoked, sig):
        native_verify(payload, sig, approval["authorizer_identity"], allowed, revoked)
    return approval


def execute_reviewed(payload, signature):
    """Internal orchestration for deployment review, not an exposed entrypoint."""
    from inspection import dispatch_internal
    from validate_semantics import instant
    with locked_state():
        policy, instance, registry, krl = load_trust()
        approval = prepare_authorization(payload, signature, policy, instance, registry, krl)
        aid, eid = approval["authorization_id"], approval["execution_id"]
        require(not (STATE / ("authorization-" + aid)).exists(), "authorization_replayed")
        require(not (STATE / ("execution-" + eid)).exists(), "execution_replayed")
        require(instant(approval["expires_at"]) > datetime.now(timezone.utc), "expired")
        create_record(STATE, "pending", canonical({"execution_id": eid}))
        create_record(STATE, "authorization-" + aid, payload)
        create_record(STATE, "authorization-signature-" + aid, signature)
        create_record(STATE, "execution-" + eid, canonical({"authorization_id": aid,
                      "policy": policy, "registry_sha256": digest(canonical(registry)),
                      "krl_sha256": digest(krl)}))
        result = dispatch_internal(PROCEDURE, OPERATION, policy["script_sha256"])
        create_record(STATE, "stdout-" + eid, result["stdout"])
        create_record(STATE, "stderr-" + eid, result["stderr"])
        evidence = {"execution_id": eid, "authorization_id": aid,
                    "exit_status": result["exit_status"],
                    "stdout_sha256": digest(result["stdout"]),
                    "stderr_sha256": digest(result["stderr"]),
                    "script_sha256": result["script_sha256"],
                    "finished_at": datetime.now(timezone.utc).isoformat()}
        create_record(STATE, "evidence-" + eid, canonical(evidence))
        (STATE / "pending").unlink()
        sync_directory(STATE)
        return evidence


def verify_reviewed(payload, signature):
    """Internal completion orchestration; requires separately reviewed deployment."""
    from validate_authority import decode_record, native_verify
    from validate import validate_record
    from validate_semantics import instant
    with locked_state():
        policy, instance, registry, krl = load_trust()
        verification = decode_record(payload)
        validate_record("verification", verification)
        eid = identifier(verification["execution_id"])
        vid = identifier(verification["verification_id"])
        execution = decode_record(protected_read(STATE / ("execution-" + eid)))
        require(execution["policy"] == policy, "policy_changed")
        aid = identifier(execution["authorization_id"])
        approval = decode_record(protected_read(STATE / ("authorization-" + aid)))
        evidence = decode_record(protected_read(STATE / ("evidence-" + eid)))
        require(evidence["execution_id"] == eid and evidence["authorization_id"] == aid,
                "execution_evidence_binding")
        for name in ("stdout", "stderr"):
            require(digest(protected_read(STATE / (name + "-" + eid))) ==
                    evidence[name + "_sha256"], "output_digest_mismatch")
        verification_binding(verification, approval, policy, evidence)
        require(instant(evidence["finished_at"]) <= instant(verification["verified_at"])
                <= datetime.now(timezone.utc), "verification_time_order")
        with signer_snapshot(registry, verification["verifier_identity"], "verification",
                             signature, krl) as (allowed, revoked, sig):
            native_verify(payload, sig, verification["verifier_identity"], allowed, revoked,
                          namespace="backlabel.verification")
        require(not (STATE / ("completed-" + eid)).exists(), "execution_completed")
        require(not (STATE / ("verification-" + vid)).exists(), "verification_replayed")
        create_record(STATE, "pending", canonical({"execution_id": eid}))
        create_record(STATE, "verification-" + vid, payload)
        create_record(STATE, "verification-signature-" + vid, signature)
        create_record(STATE, "completed-" + eid, canonical({"verification_id": vid,
                      "evidence_sha256": digest(canonical(evidence))}))
        (STATE / "pending").unlink()
        sync_directory(STATE)


def run_candidate(payload, signature):
    """Disabled until deployment review; never grant sudo access to this module."""
    raise ValueError("deployment_not_authorized")


def complete_candidate(payload, signature):
    """Disabled until deployment review."""
    raise ValueError("deployment_not_authorized")


if __name__ == "__main__":
    raise SystemExit("BLOCKED: deployment not authorized")
