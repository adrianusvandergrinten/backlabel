#!/usr/bin/env python3
"""Protected gate for the sole fixed inspection operation."""
import hashlib
import json
import os
import re
import stat
import tempfile
import fcntl
import subprocess
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from inspection import require, PROCEDURE, OPERATION, LIMIT, ENVIRONMENT

TRUST = Path("/etc/backlabel/trust")
STATE = Path("/var/lib/backlabel/operational")
SCOPE = "read_only_system_inspection"
MODEL = Path(__file__).resolve().parent.parent / "backlabel.json"
INSTALLATION = MODEL.with_name("installation.json")


def now():
    return datetime.now(timezone.utc)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(record):
    data = json.dumps(record, sort_keys=True, allow_nan=False,
                      separators=(",", ":"), ensure_ascii=True).encode() + b"\n"
    require(len(data) <= LIMIT, "record_size")
    return data


def identifier(value):
    require(isinstance(value, str) and str(UUID(value)) == value, "canonical_uuid")
    return value


def present(path):
    return os.path.lexists(path)


def protected_directory(path, private=False):
    require(path.is_absolute(), "absolute_path_required")
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022, "unsafe_directory")
    if private:
        require(stat.S_IMODE(path.stat().st_mode) == 0o700, "private_directory")


def protected_read(path, mode=None):
    protected_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1 and not info.st_mode & 0o022,
                "unsafe_record")
        if mode is not None:
            require(stat.S_IMODE(info.st_mode) == mode, "record_mode")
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
    protected_directory(directory)
    require(re.fullmatch(r"[a-z0-9-]+", name) is not None, "record_name")
    require(len(data) <= LIMIT, "record_size")
    fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(directory)


def atomic_record(directory, name, data, mode=0o600):
    """Replace one protected file durably; multi-file updates require a journal."""
    protected_directory(directory)
    require(len(data) <= LIMIT, "record_size")
    require(re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name) is not None, "record_name")
    target = directory / name
    if present(target):
        protected_read(target, mode)
    fd, temporary = tempfile.mkstemp(prefix=".backlabel-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        sync_directory(directory)
    finally:
        if present(temporary):
            os.unlink(temporary)


@contextmanager
def locked_state(recovery=False):
    """Shared by the broker and all administrative trust mutations."""
    require(os.geteuid() == 0, "root_broker_required")
    protected_directory(STATE.parent, private=True)
    protected_directory(STATE, private=True)
    for directory in ("executions", "authorizations", "verifications"):
        protected_directory(STATE.parent / directory, private=True)
    fd = os.open(STATE / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                "unsafe_lock")
        # Fail fast under contention, including a stalled request.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not recovery:
            require(not present(STATE / "pending"), "interrupted_operation")
            require(not present(TRUST / "pending-update"), "trust_update_pending")
        yield
    finally:
        os.close(fd)


def state_path(name):
    """Use the declared private record directories, with a separate broker journal."""
    for prefix, directory in (("execution-", "executions"), ("authorization-", "authorizations"),
                              ("verification-", "verifications")):
        if name.startswith(prefix):
            return STATE.parent / directory / name
    return STATE / name


def state_create(name, data):
    path = state_path(name)
    create_record(path.parent, path.name, data)


def state_replace(name, data):
    path = state_path(name)
    atomic_record(path.parent, path.name, data)


def state_read(name):
    return protected_read(state_path(name), 0o600)


def state_present(name):
    return present(state_path(name))


def clear_marker(path):
    path.unlink()
    sync_directory(path.parent)


def policy_parameters(policy):
    require(set(policy) == {"instance_id", "repository_commit", "executor_identity",
                           "executor_uid", "script_sha256"}, "policy_fields")
    identifier(policy["instance_id"])
    identifier(policy["executor_identity"])
    require(type(policy["executor_uid"]) is int and 0 < policy["executor_uid"] < 2**32-1,
            "executor_uid")
    require(re.fullmatch(r"[0-9a-f]{40}", policy["repository_commit"]) is not None,
            "commit_digest")
    require(re.fullmatch(r"[0-9a-f]{64}", policy["script_sha256"]) is not None,
            "script_digest")
    return canonical({"procedure_id": PROCEDURE, "operation": OPERATION, **policy})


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
    outcome = verification["outcome"]
    if outcome == "passed":
        require(evidence["exit_status"] == 0 and evidence["termination"] == "exited",
                "inspection_failed")
        require(not verification["unresolved_findings"], "verification_not_passed")
    else:
        require(bool(verification["unresolved_findings"]), "unresolved_findings_required")
    require(verification["conditions"] == [{"condition": "inspection_evidence_reviewed",
            "outcome": outcome, "evidence": {"sha256": digest(canonical(evidence))}}],
            "evidence_binding")


def require_install_policy(policy):
    from validate_authority import decode_record
    manifest = decode_record(protected_read(INSTALLATION, 0o644))
    require(manifest["repository_commit"] == policy["repository_commit"] and
            manifest["files"]["system/inspect.sh"] == policy["script_sha256"],
            "installation_policy_binding")


def check_trust_layout():
    protected_directory(TRUST)
    require(stat.S_IMODE(TRUST.parent.stat().st_mode) == 0o755
            and stat.S_IMODE(TRUST.stat().st_mode) == 0o755, "trust_mode")


def load_trust():
    from validate_authority import decode_record
    from validate import validate_record
    from trust_lifecycle import check_snapshot
    check_trust_layout()
    require(not present(TRUST / "pending-update"), "trust_update_pending")
    policy = decode_record(protected_read(TRUST / "operational-policy.json", 0o644))
    policy_parameters(policy)
    require_install_policy(policy)
    instance = decode_record(protected_read(STATE.parent / "instance.json", 0o600))
    registry = decode_record(protected_read(TRUST / "identities.json", 0o644))
    validate_record("instance", instance)
    for field in ("instance_id", "repository_commit"):
        require(instance[field] == policy[field], "policy_instance_binding")
    krl = protected_read(TRUST / "revoked_keys", 0o644)
    check_snapshot(instance, registry, protected_read(TRUST / "allowed_signers", 0o644), krl)
    require(eligible(registry, policy["executor_identity"], "execution")["identity_type"]
            in ("agent", "human"), "executor_identity_type")
    return policy, instance, registry, krl


def eligible(registry, principal, purpose, identity_type=None):
    from trust import fingerprint
    identifier(principal)
    entries = [e for e in registry["identities"] if e["identity_id"] == principal
               and e["status"] == "active" and e["key_purpose"] == purpose
               and (identity_type is None or e["identity_type"] == identity_type)]
    require(len(entries) == 1, "unique_active_signer")
    entry = entries[0]
    require(fingerprint(entry["public_key"]) == entry["fingerprint"], "fingerprint")
    return entry


@contextmanager
def signer_snapshot(registry, principal, purpose, signature, krl, identity_type=None):
    entry = eligible(registry, principal, purpose, identity_type)
    namespace = "backlabel." + purpose
    line = (principal + ' namespaces="' + namespace + '" '
            + " ".join(entry["public_key"].split()) + "\n").encode()
    with tempfile.TemporaryDirectory(dir=STATE) as directory:
        root = Path(directory)
        for name, data in (("allowed", line), ("revoked", krl), ("signature", signature)):
            create_record(root, name, data)
        yield root / "allowed", root / "revoked", root / "signature"


def verify_signature(payload, signature, registry, krl, principal, purpose, identity_type=None):
    from validate_authority import native_verify
    with signer_snapshot(registry, principal, purpose, signature, krl,
                         identity_type) as (allowed, revoked, sig):
        native_verify(payload, sig, principal, allowed, revoked,
                      namespace="backlabel." + purpose)


def prepare_authorization(payload, signature, policy, instance, registry, krl):
    from validate_authority import decode_record, check_candidate
    from validate import validate_record
    approval = decode_record(payload)
    validate_record("authorization", approval)
    parameters = approval_binding(approval, policy)
    execution = {**approval, "executor_identity": policy["executor_identity"]}
    check_candidate(approval, execution, registry, SCOPE, parameters, now())
    verify_signature(payload, signature, registry, krl, approval["authorizer_identity"],
                     "authorization", "human")
    return approval


def require_clock():
    result = subprocess.run(["/usr/bin/timedatectl", "show", "-p", "NTPSynchronized",
                             "--value"], env=ENVIRONMENT, cwd="/", capture_output=True,
                            timeout=10, check=False)
    require(result.returncode == 0 and result.stdout.strip() == b"yes", "clock_not_synchronized")


def readiness(policy):
    """Actual local prerequisites; never perform package or configuration changes."""
    from inspection import protected_script, SCRIPT
    from validate import structural_validator
    from formats import ineffective_formats, format_checker
    # This operation itself inspects system readiness; it does not require the
    # broader package/upgrade prerequisites to have passed.
    require(b"ID=arch" in Path("/etc/os-release").read_bytes().splitlines(), "arch_required")
    require(not ineffective_formats(format_checker()), "format_capability")
    structural_validator("execution")
    require_clock()
    protected_script(SCRIPT, policy["script_sha256"])
    return {"arch": True, "root": True, "clock_synchronized": True,
            "formats": True, "script_digest": policy["script_sha256"]}


def lifecycle_model():
    from validate_authority import decode_record
    return decode_record(protected_read(MODEL))["execution"]["state_model"]


def get_record(name):
    from validate_authority import decode_record
    return decode_record(state_read(name))


def transition(record, target, model, stamp, findings=None):
    from validate_semantics import instant
    require(target in model["transitions"][record["state"]], "forbidden_transition")
    require(instant(record["updated_at"]) <= stamp, "time_order")
    record["transition_history"].append({"from_state": record["state"], "to_state": target,
        "recorded_at": stamp.isoformat(), "executor_identity": record["executor_identity"]})
    record["state"], record["updated_at"] = target, stamp.isoformat()
    if findings is not None:
        record["unresolved_findings"] = findings


def persist_execution(record, instance, registry, approval, model, verification=None):
    from validate import validate_record
    from validate_semantics import check_records
    validate_record("execution", record)
    check_records(instance, record, [approval] if record["authorization_ids"] else [],
                  [verification] if verification is not None else [], registry, model, now())
    state_replace("execution-" + record["execution_id"], canonical(record))


def execute_reviewed(payload, signature, executor_signature, caller_uid):
    """Only callable through the protected broker after deployment authorization."""
    from inspection import dispatch_internal
    from validate_semantics import instant
    with locked_state():
        policy, instance, registry, krl = load_trust()
        require(caller_uid == policy["executor_uid"], "executor_uid_mismatch")
        approval = prepare_authorization(payload, signature, policy, instance, registry, krl)
        verify_signature(payload, executor_signature, registry, krl,
                         policy["executor_identity"], "execution")
        aid, eid = approval["authorization_id"], approval["execution_id"]
        require(not state_present("authorization-" + aid), "authorization_replayed")
        require(not state_present("revoked-" + aid), "authorization_revoked")
        require(not state_present("execution-" + eid), "execution_replayed")
        require(not state_present("reserved-" + eid), "execution_replayed")
        prerequisites = readiness(policy)
        model = lifecycle_model()
        stamp = now()
        require(instant(approval["issued_at"]) <= stamp < instant(approval["expires_at"]),
                "authorization_not_current")
        record = {"schema_version": "1.0.0", "instance_id": policy["instance_id"],
                  "execution_id": eid, "procedure_id": PROCEDURE, "operation": OPERATION,
                  "repository_commit": policy["repository_commit"],
                  "executor_identity": policy["executor_identity"],
                  "parameters_digest": approval["parameters_digest"], "state": "pending",
                  "authorization_ids": [], "verification_ids": [], "transition_history": [],
                  "unresolved_findings": [], "created_at": stamp.isoformat(),
                  "updated_at": stamp.isoformat()}
        state_replace("pending", canonical({"kind": "execution", "execution_id": eid,
                                                  "authorization_id": aid}))
        state_create("reserved-" + eid, canonical({"authorization_id": aid}))
        state_create("authorization-" + aid, payload)
        state_create("authorization-signature-" + aid, signature)
        state_create("executor-signature-" + eid, executor_signature)
        state_create("registry-" + eid, canonical(registry))
        state_create("krl-" + eid, krl)
        context = {"authorization_sha256": digest(payload), "signature_sha256": digest(signature),
                   "executor_signature_sha256": digest(executor_signature), "policy": policy,
                   "registry_sha256": digest(canonical(registry)), "krl_sha256": digest(krl),
                   "prerequisites": prerequisites}
        state_create("context-" + eid, canonical(context))
        persist_execution(record, instance, registry, approval, model)
        transition(record, "assessing", model, now())
        persist_execution(record, instance, registry, approval, model)
        record["authorization_ids"] = [aid]
        transition(record, "authorized", model, now())
        persist_execution(record, instance, registry, approval, model)
        transition(record, "executing", model, now())
        persist_execution(record, instance, registry, approval, model)

        def revalidate_time():
            require_clock()
            require(instant(record["updated_at"]) <= now(), "clock_regressed")
            require(instant(approval["issued_at"]) <= now() < instant(approval["expires_at"]),
                    "authorization_not_current")

        try:
            result = dispatch_internal(PROCEDURE, OPERATION, policy["script_sha256"], revalidate_time)
        except (OSError, ValueError, subprocess.SubprocessError):
            result = {"exit_status": -1, "termination": "dispatch_error", "stdout": b"",
                      "stderr": b"", "script_sha256": policy["script_sha256"]}
        for name in ("stdout", "stderr"):
            state_create(name + "-" + eid, result[name])
        evidence = {"execution_id": eid, "authorization_id": aid,
                    "exit_status": result["exit_status"], "termination": result["termination"],
                    "stdout_sha256": digest(result["stdout"]),
                    "stderr_sha256": digest(result["stderr"]),
                    "script_sha256": result["script_sha256"],
                    "context_sha256": digest(canonical(context)),
                    "finished_at": now().isoformat()}
        state_create("evidence-" + eid, canonical(evidence))
        success = evidence["exit_status"] == 0 and evidence["termination"] == "exited"
        transition(record, "verifying" if success else "failed", model, now(),
                   [] if success else ["inspection_execution_unsuccessful"])
        persist_execution(record, instance, registry, approval, model)
        clear_marker(STATE / "pending")
        return {"execution_id": eid, "state": record["state"]}


def verify_reviewed(payload, signature, caller_uid=None):
    from validate_authority import decode_record
    from validate import validate_record
    from validate_semantics import instant
    with locked_state():
        policy, instance, registry, krl = load_trust()
        require(caller_uid is None or caller_uid == policy["executor_uid"], "executor_uid_mismatch")
        require_clock()
        verification = decode_record(payload)
        validate_record("verification", verification)
        eid = identifier(verification["execution_id"])
        vid = identifier(verification["verification_id"])
        record = get_record("execution-" + eid)
        require(record["execution_id"] == eid and record["state"] == "verifying",
                "verification_state_required")
        require(len(record["authorization_ids"]) == 1, "approval_reference")
        aid = identifier(record["authorization_ids"][0])
        context = get_record("context-" + eid)
        historical_policy = context["policy"]
        policy_parameters(historical_policy)
        require(all(historical_policy[field] == policy[field] for field in
                    ("instance_id", "repository_commit", "script_sha256"))
                and record["executor_identity"] == historical_policy["executor_identity"],
                "policy_changed")
        evidence = get_record("evidence-" + eid)
        require(evidence["execution_id"] == eid and evidence["authorization_id"] == aid
                and evidence["context_sha256"] == digest(canonical(context))
                and evidence["script_sha256"] == policy["script_sha256"], "execution_evidence_binding")
        for name in ("stdout", "stderr"):
            require(digest(state_read(name + "-" + eid)) ==
                    evidence[name + "_sha256"], "output_digest_mismatch")
        approval_bytes = state_read("authorization-" + aid)
        approval_sig = state_read("authorization-signature-" + aid)
        executor_sig = state_read("executor-signature-" + eid)
        old_registry_bytes = state_read("registry-" + eid)
        old_krl = state_read("krl-" + eid)
        for name, data in (("authorization", approval_bytes), ("signature", approval_sig),
                           ("executor_signature", executor_sig), ("registry", old_registry_bytes),
                           ("krl", old_krl)):
            require(context[name + "_sha256"] == digest(data), "retained_evidence_digest")
        approval = decode_record(approval_bytes)
        validate_record("authorization", approval)
        approval_binding(approval, historical_policy)
        require(approval["authorization_id"] == aid and approval["execution_id"] == eid
                and approval["decision"] == "approved", "approval_binding")
        old_registry = decode_record(old_registry_bytes)
        verify_signature(approval_bytes, approval_sig, old_registry, old_krl,
                         approval["authorizer_identity"], "authorization", "human")
        verify_signature(approval_bytes, executor_sig, old_registry, old_krl,
                         historical_policy["executor_identity"], "execution")
        executing = [step for step in record["transition_history"] if step["to_state"] == "executing"]
        require(len(executing) == 1 and instant(approval["issued_at"]) <= instant(record["created_at"])
                <= instant(executing[0]["recorded_at"]) < instant(approval["expires_at"]),
                "historical_authorization_time")
        verification_binding(verification, approval, historical_policy, evidence)
        require(verification["verifier_identity"] != policy["executor_identity"],
                "independent_verifier_required")
        require(max(instant(record["updated_at"]), instant(evidence["finished_at"]))
                <= instant(verification["verified_at"]) <= now(), "verification_time_order")
        verify_signature(payload, signature, registry, krl, verification["verifier_identity"],
                         "verification")
        require(not state_present("verification-" + vid), "verification_replayed")
        state_replace("pending", canonical({"kind": "verification", "execution_id": eid,
                                                  "verification_id": vid}))
        state_create("verification-" + vid, payload)
        state_create("verification-signature-" + vid, signature)
        state_create("verification-registry-" + vid, canonical(registry))
        state_create("verification-krl-" + vid, krl)
        record["verification_ids"] = [vid]
        target = {"passed": "completed", "failed": "failed", "pending": "blocked"}[verification["outcome"]]
        model = lifecycle_model()
        transition(record, target, model, now(), verification["unresolved_findings"])
        persist_execution(record, instance, registry, approval, model, verification)
        clear_marker(STATE / "pending")
        return {"execution_id": eid, "state": record["state"]}


def run_candidate(payload, signature):
    raise ValueError("deployment_not_authorized")


def complete_candidate(payload, signature):
    raise ValueError("deployment_not_authorized")


def revoke_approval(payload, signature):
    from validate import validate_record
    from validate_authority import decode_record
    from validate_semantics import instant
    with locked_state():
        require_clock()
        policy, instance, registry, krl = load_trust()
        approval = decode_record(payload)
        validate_record("authorization", approval)
        approval_binding(approval, policy)
        require(approval["decision"] == "revoked" and
                instant(approval["issued_at"]) <= now() < instant(approval["expires_at"]),
                "revocation_not_current")
        verify_signature(payload, signature, registry, krl, approval["authorizer_identity"],
                         "authorization", "human")
        aid = approval["authorization_id"]
        require(not state_present("revoked-" + aid), "authorization_revoked")
        # The journal is written first: any interruption remains fail-closed.
        state_replace("pending", canonical({"kind": "revocation", "execution_id": approval["execution_id"],
                                            "authorization_id": aid}))
        state_create("revoked-" + aid, payload)
        state_create("revoked-signature-" + aid, signature)
        clear_marker(STATE / "pending")
        return {"authorization_id": aid, "revoked": True}


def recover_execution(confirmation):
    """Administrator-only, no execution retry and no consumption rollback."""
    from validate import validate_record
    with locked_state(recovery=True):
        require(not present(TRUST / "pending-update"), "trust_update_pending")
        marker_bytes = protected_read(STATE / "pending", 0o600)
        marker = get_record("pending")
        eid = identifier(marker["execution_id"])
        require(confirmation == "ABANDON " + eid + " " + digest(marker_bytes),
                "human_confirmation_required")
        require(marker["kind"] in ("execution", "verification", "revocation"), "marker_kind")
        # Never permit interrupted identifiers to be reused, even if execution
        # stopped before writing the corresponding schema record.
        if marker["kind"] in ("execution", "revocation"):
            aid = identifier(marker["authorization_id"])
            if not state_present("revoked-" + aid):
                state_replace("revoked-" + aid, canonical({"interrupted": True, "execution_id": eid}))
            if marker["kind"] == "execution" and not state_present("reserved-" + eid):
                state_replace("reserved-" + eid, canonical({"authorization_id": aid}))
        else:
            vid = identifier(marker["verification_id"])
            if not state_present("verification-" + vid):
                state_replace("verification-" + vid, canonical({"interrupted": True, "execution_id": eid}))
        if marker["kind"] != "revocation" and state_present("execution-" + eid):
            record = get_record("execution-" + eid)
            validate_record("execution", record)
            require(record["execution_id"] == eid, "execution_binding")
            if record["state"] not in ("failed", "blocked", "completed", "not_applicable"):
                model = lifecycle_model()
                if record["state"] == "pending":
                    transition(record, "assessing", model, now())
                transition(record, "blocked", model, now(), ["interrupted_operation_requires_reassessment"])
                validate_record("execution", record)
                state_replace("execution-" + eid, canonical(record))
        # A completed record may have been committed immediately before a crash.
        # The explicit administrator review is necessary before preserving it.
        name = "recovery-" + digest(marker_bytes)
        if not present(STATE / name):
            state_replace(name, canonical({"marker_sha256": digest(marker_bytes),
                          "decision": confirmation, "recovered_at": now().isoformat()}))
        clear_marker(STATE / "pending")
        return {"execution_id": eid, "recovered": True}


if __name__ == "__main__":
    raise SystemExit("BLOCKED: internal module")
