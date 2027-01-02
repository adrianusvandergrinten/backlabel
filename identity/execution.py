#!/usr/bin/env python3
"""Synthetic execution lifecycle only; never launches an operation."""
import hashlib
from datetime import datetime, timezone
from uuid import UUID

from validate_semantics import require, instant


def transition(store, execution_id, expected, target, model, executor, now,
               authorization_id=None):
    require(str(UUID(execution_id)) == execution_id, "execution_uuid")
    require(now.utcoffset() is not None, "timezone_required")
    name = "execution-" + execution_id
    with store.transaction():
        store.require_clean()
        record = store.read(name)
        require(record is not None and record["execution_id"] == execution_id,
                "execution_missing")
        require(record.get("synthetic_only") is True, "synthetic_only")
        require(record["state"] == expected, "stale_state")
        require(target in model["transitions"][expected], "forbidden_transition")
        require(instant(record["updated_at"]) <= now, "time_order")
        # No evidence-based operational guard is implemented here.
        # Only the synthetic authorized path may enter executing.
        if target == "executing":
            require(expected == "authorized" and authorization_id is not None,
                    "synthetic_authorization_required")
            require(str(UUID(authorization_id)) == authorization_id, "authorization_uuid")
            require(authorization_id in record["authorization_ids"], "authorization_binding")
            # Consume before advancing state. A crash may strand approval,
            # but must not permit reuse. No automatic rollback or retry.
            store.consume("authorization", authorization_id, execution_id)
        require(target != "completed", "completion_guard_not_implemented")
        stamp = now.astimezone(timezone.utc).isoformat()
        record["transition_history"].append(dict(from_state=expected, to_state=target,
                                                  recorded_at=stamp, executor_identity=executor))
        record["state"] = target
        record["updated_at"] = stamp
        store.write(name, record)
        return record


def interruption_status(record):
    if record["state"] in ("executing", "verifying"):
        return "reassessment_required"
    return "no_interrupted_execution_detected"


def guarded_candidate_start(store, execution_id, instance, registry, payload,
                            signature, expected_scope, parameter_bytes,
                            allowed_signers, revoked_keys, required, evidence,
                            model):
    """Isolated integration path. No operational action is launched.

    Synthetic evidence and caller-selected trust are not authoritative.
    The older transition helper remains a synthetic unit-test interface.
    """
    from validate_authority import validate_signed_candidate, decode_record
    from validate_semantics import check_required_evidence, check_records
    from trust import check_candidate_registry, assessed_candidate_files
    require(str(UUID(execution_id)) == execution_id, "execution_uuid")
    name = "execution-" + execution_id
    with store.transaction():
        store.require_clean()
        record = store.read(name)
        require(record is not None and record["execution_id"] == execution_id,
                "execution_missing")
        require(record.get("synthetic_only") is True, "synthetic_only")
        require(record["state"] == "authorized", "reassessment_or_authorization_required")
        check_required_evidence(required, evidence)
        check_candidate_registry(instance, registry)
        canonical = {k: v for k, v in record.items() if k != "synthetic_only"}
        principal = decode_record(payload)["authorizer_identity"]
        with assessed_candidate_files(instance, registry, allowed_signers, revoked_keys,
                                      "backlabel.authorization", principal) as (allowed, revoked):
            approval = validate_signed_candidate(payload, signature, instance, canonical, registry,
                                        expected_scope, parameter_bytes, allowed, revoked)
        now = datetime.now(timezone.utc)
        check_records(instance, record, [approval], [], registry, model, now)
        require("executing" in model["transitions"]["authorized"], "forbidden_transition")
        require(instant(approval["issued_at"]) <= now < instant(approval["expires_at"]),
                "authorization_not_current")
        aid = approval["authorization_id"]
        require(str(UUID(aid)) == aid, "authorization_uuid")
        require(store.read("authorization-" + aid) is None, "already_consumed")
        with store.guarded_update(execution_id):
            store.consume("authorization", aid, execution_id)
            store.write("approval-digest-" + aid, {"sha256": hashlib.sha256(payload).hexdigest(),
                        "binding": execution_id})
            store.write("approval-evidence-" + aid, {"payload_hex": payload.hex(),
                        "binding": execution_id})
            stamp = now.isoformat()
            record["transition_history"].append(dict(from_state="authorized",
                to_state="executing", recorded_at=stamp,
                executor_identity=record["executor_identity"]))
            record["state"] = "executing"
            record["updated_at"] = stamp
            store.write(name, record)
        return record


def guarded_candidate_complete(store, execution_id, instance, registry, approval_payload,
                               verification_payload, signature, allowed_signers, revoked_keys,
                               required, model):
    """Signed synthetic completion; no operational trust or evidence truth claim."""
    from validate_authority import decode_record
    from validate_verification import verify_candidate
    approval = decode_record(approval_payload)
    verification = decode_record(verification_payload)
    from validate import validate_record
    from validate_semantics import check_records, check_required_evidence
    from trust import check_candidate_registry, assessed_candidate_files
    require(str(UUID(execution_id)) == execution_id, "execution_uuid")
    name = "execution-" + execution_id
    with store.transaction():
        store.require_clean()
        record = store.read(name)
        require(record is not None and record.get("synthetic_only") is True
                and record["execution_id"] == execution_id, "synthetic_only")
        require(record["state"] == "verifying", "verification_state_required")
        require("completed" in model["transitions"]["verifying"], "forbidden_transition")
        canonical = {k: v for k, v in record.items() if k != "synthetic_only"}
        for kind, item in (("instance", instance), ("identity-registry", registry),
                           ("execution", canonical), ("authorization", approval),
                           ("verification", verification)):
            validate_record(kind, item)
        check_candidate_registry(instance, registry)
        marker = store.read("authorization-" + approval["authorization_id"])
        require(marker == {"binding": execution_id, "consumed": True}, "consumption_missing")
        require(store.read("approval-digest-" + approval["authorization_id"]) ==
                {"sha256": hashlib.sha256(approval_payload).hexdigest(), "binding": execution_id},
                "approval_digest_mismatch")
        require(store.read("approval-evidence-" + approval["authorization_id"]) ==
                {"payload_hex": approval_payload.hex(), "binding": execution_id},
                "approval_evidence_mismatch")
        require(approval["decision"] == "approved", "approval_required")
        require(verification["verifier_identity"] != record["executor_identity"],
                "independent_verifier_required")
        with assessed_candidate_files(instance, registry, allowed_signers, revoked_keys,
                                      "backlabel.verification", verification["verifier_identity"]) as (allowed, revoked):
            verification = verify_candidate(verification_payload, signature, registry,
                                            allowed, revoked)
        require(verification["outcome"] == "passed", "verification_not_passed")
        conditions = verification["conditions"]
        evidence = {item["condition"]: item for item in conditions}
        require(len(evidence) == len(conditions), "duplicate_condition")
        check_required_evidence(required, evidence)
        now = datetime.now(timezone.utc)
        require(instant(record["updated_at"]) <= instant(verification["verified_at"]) <= now,
                "verification_time_order")
        require(not record["verification_ids"], "prior_verification_requires_reassessment")
        record["verification_ids"] = [verification["verification_id"]]
        record["transition_history"].append(dict(from_state="verifying", to_state="completed",
            recorded_at=now.isoformat(), executor_identity=record["executor_identity"]))
        record["state"] = "completed"
        record["updated_at"] = now.isoformat()
        canonical = {k: v for k, v in record.items() if k != "synthetic_only"}
        validate_record("execution", canonical)
        check_records(instance, canonical, [approval], [verification], registry, model, now)
        vid = verification["verification_id"]
        require(str(UUID(vid)) == vid, "verification_uuid")
        require(store.read("verification-" + vid) is None, "verification_replayed")
        with store.guarded_update(execution_id):
            store.write("verification-" + vid, {"binding": execution_id,
                        "sha256": hashlib.sha256(verification_payload).hexdigest(),
                        "payload_hex": verification_payload.hex()})
            store.write(name, record)
        return record
