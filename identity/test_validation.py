#!/usr/bin/env python3
"""Synthetic structural tests; no operational records or authority."""
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

HERE = Path(__file__).resolve().parent
UID = "123e4567-e89b-12d3-a456-426614174000"
STAMP = "2026-01-01T00:00:00Z"


def fixtures():
    base = dict(schema_version="1.0.0", instance_id=UID)
    operation = dict(base, execution_id=UID, procedure_id="synthetic",
                     operation="synthetic", repository_commit="synthetic")
    identity = dict(base, identity_id=UID, identity_type="human", key_id=UID,
                    key_purpose="synthetic", public_key="synthetic-not-a-key",
                    fingerprint="synthetic", status="active", enrolled_at=STAMP,
                    enrollment_evidence={})
    return {
        "instance": dict(base, created_at=STAMP,
                         repository_source="https://example.invalid/repository",
                         repository_commit="synthetic"),
        "execution": dict(operation, executor_identity="synthetic",
                          parameters_digest="synthetic", state="pending",
                          authorization_ids=[], verification_ids=[],
                          transition_history=[], unresolved_findings=[],
                          created_at=STAMP, updated_at=STAMP),
        "authorization": dict(operation, authorization_id=UID, scope="synthetic",
                              parameters_digest="synthetic",
                              authorizer_identity="synthetic", decision="approved",
                              issued_at=STAMP, expires_at=STAMP,
                              authorization_evidence={}),
        "verification": dict(operation, verification_id=UID,
                             verifier_identity="synthetic", verified_at=STAMP,
                             conditions=[], outcome="pending", unresolved_findings=[]),
        "identity": identity,
        "identity-registry": dict(base, revision=1, updated_at=STAMP,
                                  identities=[identity]),
    }


def main():
    checker = FormatChecker()
    for fmt, valid in (("uuid", UID), ("date-time", STAMP),
                       ("uri", "https://example.invalid/repository")):
        validator = Draft202012Validator({"type": "string", "format": fmt},
                                         format_checker=checker)
        if (fmt not in checker.checkers or not validator.is_valid(valid)
                or validator.is_valid("invalid")):
            print("BLOCKED: ineffective " + fmt + " format validation")
            return 2
    records = fixtures()
    passed = failed = 0
    with tempfile.TemporaryDirectory(prefix="backlabel-validation-") as directory:
        path = Path(directory) / "synthetic.json"

        def check(name, label, payload, expected):
            nonlocal passed, failed
            path.write_text(payload, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-B", str(HERE / "validate.py"), name, str(path)],
                capture_output=True, text=True, check=False)
            # A prerequisite or internal error is not an expected rejection.
            good = (result.returncode == expected and
                    (result.stdout.strip() == "PASS: structural validation only"
                     if expected == 0 else
                     result.stderr.strip() == "FAIL: record does not conform to schema"))
            if label in ("duplicate_member", "nonstandard_constant"):
                good = (result.returncode == 1 and
                        result.stderr.strip() == "FAIL: validation unavailable (ValueError)")
            print(("PASS: " if good else "FAIL: ") + name + "/" + label)
            passed += int(good)
            failed += int(not good)

        for name, record in records.items():
            check(name, "valid", json.dumps(record), 0)
            for label, field, value in (
                ("missing_required", "instance_id", None),
                ("unexpected_field", "unexpected", True),
                ("invalid_uuid", "instance_id", "invalid"),
                ("invalid_timestamp", next(k for k in record if k.endswith("_at")), "invalid"),
            ):
                candidate = copy.deepcopy(record)
                if label == "missing_required":
                    del candidate[field]
                else:
                    candidate[field] = value
                check(name, label, json.dumps(candidate), 1)
        for name, field in (("execution", "state"), ("authorization", "decision"),
                            ("verification", "outcome"), ("identity", "status")):
            candidate = copy.deepcopy(records[name])
            candidate[field] = "invalid"
            check(name, "invalid_enum", json.dumps(candidate), 1)
        candidate = copy.deepcopy(records["identity-registry"])
        candidate["identities"][0]["key_id"] = "invalid"
        check("identity-registry", "invalid_nested_identity", json.dumps(candidate), 1)
        payload = json.dumps(records["instance"])
        check("instance", "duplicate_member", '{"schema_version":"1.0.0",' + payload[1:], 1)
        check("instance", "nonstandard_constant", '{"unexpected":NaN,' + payload[1:], 1)
    print(f"Structural tests: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("FAIL: test infrastructure (" + type(exc).__name__ + ")", file=sys.stderr)
        sys.exit(1)
