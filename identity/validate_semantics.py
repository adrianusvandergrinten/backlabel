#!/usr/bin/env python3
"""Check record consistency only. Never authorize execution."""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def instant(value):
    from formats import parse_timestamp
    return parse_timestamp(value)


def check_registry(instance, registry):
    require(registry["instance_id"] == instance["instance_id"], "registry_instance")
    keys, identities, public_keys = set(), {}, {}
    for entry in registry["identities"]:
        require(entry["instance_id"] == instance["instance_id"], "identity_instance")
        key = entry["key_id"]
        identity = entry["identity_id"]
        require(key not in keys, "duplicate_key_id")
        keys.add(key)
        require(identities.setdefault(identity, entry["identity_type"]) ==
                entry["identity_type"], "inconsistent_identity_type")
        require(entry["public_key"] not in public_keys, "duplicate_public_key")
        public_keys[entry["public_key"]] = identity


def check_records(instance, execution, authorizations, verifications, registry,
                  model, now):
    check_registry(instance, registry)
    require(execution["instance_id"] == instance["instance_id"], "execution_instance")
    require(execution["repository_commit"] == instance["repository_commit"],
            "instance_revision")
    created, updated = map(instant, (execution["created_at"], execution["updated_at"]))
    require(instant(instance["created_at"]) <= created <= updated <= now,
            "execution_time_order")
    state, previous = model["initial_state"], created
    for step in execution["transition_history"]:
        require(step["from_state"] == state, "history_discontinuity")
        require(step["to_state"] in model["transitions"][state], "forbidden_transition")
        recorded = instant(step["recorded_at"])
        require(previous <= recorded <= updated, "history_time_order")
        previous, state = recorded, step["to_state"]
    require(state == execution["state"], "history_final_state")
    for records, field, references in (
        (authorizations, "authorization_id", execution["authorization_ids"]),
        (verifications, "verification_id", execution["verification_ids"]),
    ):
        ids = [record[field] for record in records]
        require(len(ids) == len(set(ids)) and set(ids) == set(references),
                "record_reference_mismatch")
        for record in records:
            for binding in ("instance_id", "execution_id", "procedure_id",
                            "operation", "repository_commit"):
                require(record[binding] == execution[binding], "binding_" + binding)
    for record in authorizations:
        require(record["parameters_digest"] == execution["parameters_digest"],
                "binding_parameters_digest")
        issued, expires = map(instant, (record["issued_at"], record["expires_at"]))
        require(issued < expires and issued <= now, "authorization_time_order")
        # Current eligibility is separate from historical record consistency.
        if execution["state"] in ("authorized", "executing"):
            require(record["decision"] == "approved", "authorization_not_approved")
            require(now < expires, "authorization_expired")
    if execution["state"] == "authorized" or any(
            step["from_state"] == "authorized" and step["to_state"] == "executing"
            for step in execution["transition_history"]):
        require(bool(authorizations), "authorization_missing")
    for record in verifications:
        require(created <= instant(record["verified_at"]) <= now,
                "verification_time_order")
        if record["outcome"] == "passed":
            require(bool(record["conditions"]) and
                    all(c["outcome"] == "passed" for c in record["conditions"]) and
                    not record["unresolved_findings"], "verification_inconsistent")
    if state == "completed":
        require(bool(verifications) and
                all(v["outcome"] == "passed" for v in verifications) and
                not execution["unresolved_findings"], "completion_evidence_missing")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", required=True, type=Path)
    parser.add_argument("--execution", required=True, type=Path)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--authorization", action="append", default=[], type=Path)
    parser.add_argument("--verification", action="append", default=[], type=Path)
    args = parser.parse_args()
    from validate import load, validate_record
    from formats import format_checker, ineffective_formats
    missing = ineffective_formats(format_checker())
    if missing:
        print("BLOCKED: ineffective " + missing[0] + " format validation")
        return 2

    def validated(name, path):
        return validate_record(name, load(path))

    check_records(validated("instance", args.instance),
                  validated("execution", args.execution),
                  [validated("authorization", p) for p in args.authorization],
                  [validated("verification", p) for p in args.verification],
                  validated("identity-registry", args.registry),
                  load(ROOT / "backlabel.json")["execution"]["state_model"],
                  datetime.now(timezone.utc))
    print("PASS: semantic consistency only; no operational authority")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # Do not echo record contents or untrusted parser diagnostics.
        print("FAIL: semantic validation (" + type(exc).__name__ + ")", file=sys.stderr)
        sys.exit(1)


def requires_reassessment(record):
    """An interrupted operation must be assessed, not automatically repeated."""
    return record["state"] in ("executing", "verifying", "blocked", "failed")


def check_required_evidence(required, evidence):
    """Check coverage of synthetic evidence, not authenticity."""
    require(bool(required) and len(set(required)) == len(required),
            "required_conditions_missing")
    require(set(evidence) == set(required), "evidence_coverage")
    for condition in required:
        item = evidence[condition]
        require(item["outcome"] == "passed" and bool(item["evidence"]),
                "required_evidence_not_passed")
