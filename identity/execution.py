#!/usr/bin/env python3
"""Synthetic execution lifecycle only; never launches an operation."""
from datetime import datetime, timezone
from uuid import UUID

from validate_semantics import require, instant


def transition(store, execution_id, expected, target, model, executor, now,
               authorization_id=None):
    require(str(UUID(execution_id)) == execution_id, "execution_uuid")
    require(now.utcoffset() is not None, "timezone_required")
    name = "execution-" + execution_id
    with store.transaction():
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
    from validate_authority import verify_candidate
    from validate_semantics import check_required_evidence, check_records
    from trust import check_candidate_registry
    require(str(UUID(execution_id)) == execution_id, "execution_uuid")
    name = "execution-" + execution_id
    with store.transaction():
        record = store.read(name)
        require(record is not None and record["execution_id"] == execution_id,
                "execution_missing")
        require(record.get("synthetic_only") is True, "synthetic_only")
        require(record["state"] == "authorized", "reassessment_or_authorization_required")
        check_required_evidence(required, evidence)
        check_candidate_registry(instance, registry)
        approval = verify_candidate(payload, signature, record, registry,
                                    expected_scope, parameter_bytes,
                                    allowed_signers, revoked_keys)
        now = datetime.now(timezone.utc)
        check_records(instance, record, [approval], [], registry, model, now)
        require("executing" in model["transitions"]["authorized"], "forbidden_transition")
        require(instant(approval["issued_at"]) <= now < instant(approval["expires_at"]),
                "authorization_not_current")
        aid = approval["authorization_id"]
        require(str(UUID(aid)) == aid, "authorization_uuid")
        store.consume("authorization", aid, execution_id)
        stamp = now.isoformat()
        record["transition_history"].append(dict(from_state="authorized",
            to_state="executing", recorded_at=stamp,
            executor_identity=record["executor_identity"]))
        record["state"] = "executing"
        record["updated_at"] = stamp
        store.write(name, record)
        return record
