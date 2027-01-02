#!/usr/bin/env python3
"""Candidate authority checks, not an operational execution gate."""
import hashlib
import io
import json
import re
import subprocess
from datetime import datetime, timezone

from validate_semantics import instant, require

NAMESPACE = "backlabel.authorization"


def decode_record(payload):
    from validate import unique_object, reject_constant
    return json.load(io.BytesIO(payload), object_pairs_hook=unique_object,
                     parse_constant=reject_constant)


def native_verify(payload, signature, principal, allowed_signers, revoked_keys, namespace=NAMESPACE):
    # Paths must come from a trusted caller. No shell, no agent-supplied command.
    result = subprocess.run(
        ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(allowed_signers),
         "-I", principal, "-n", namespace, "-s", str(signature),
         "-r", str(revoked_keys)],
        input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=15, check=False, cwd="/",
        env={"PATH": "/usr/bin", "LC_ALL": "C", "HOME": "/root"})
    require(result.returncode == 0, "signature_rejected")


def check_candidate(record, execution, registry, expected_scope, parameter_bytes,
                    now):
    """Pure checks; caller must separately establish structural validity and trust."""
    for field in ("instance_id", "execution_id", "procedure_id", "operation",
                  "repository_commit", "parameters_digest"):
        require(record[field] == execution[field], "binding_" + field)
    require(registry["instance_id"] == execution["instance_id"], "registry_instance")
    require(record["decision"] == "approved", "approval_required")
    require(instant(record["issued_at"]) <= now < instant(record["expires_at"]),
            "authorization_not_current")
    require(bool(expected_scope) and record["scope"] == expected_scope, "scope_mismatch")
    # Explicit encoding convention for this candidate implementation.
    digest = "sha256:" + hashlib.sha256(parameter_bytes).hexdigest()
    require(record["parameters_digest"] == digest, "parameter_digest_mismatch")
    principal = record["authorizer_identity"]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+", principal) is not None,
            "invalid_principal")
    matches = [entry for entry in registry["identities"]
               if entry["identity_id"] == principal
               and entry["instance_id"] == execution["instance_id"]
               and entry["identity_type"] == "human"
               and entry["status"] == "active"
               and entry["key_purpose"] == "authorization"]
    require(len(matches) == 1, "unique_active_human_key_required")
    require(principal != execution["executor_identity"], "self_authorization")
    return matches[0]


def verify_candidate(payload, signature, execution, registry, expected_scope,
                     parameter_bytes, allowed_signers, revoked_keys):
    """Check exact bytes and one expected key in a caller-protected trust snapshot.

    Not an operational API: structural validation, trusted snapshot acquisition,
    actual scope derivation, revocation freshness and replay prevention are external.
    """
    record = decode_record(payload)
    entry = check_candidate(record, execution, registry, expected_scope,
                            parameter_bytes, datetime.now(timezone.utc))
    from trust import signer_line
    # Restrict the allowed-signers file to exactly the selected registry key.
    # This initial profile intentionally excludes multi-key rotation and options
    # other than the fixed namespace restriction.
    key = entry["public_key"].split()
    require(len(key) == 2 and key[0] == "ssh-ed25519", "unsupported_key_encoding")
    principal = record["authorizer_identity"]
    expected = signer_line(entry)
    require(allowed_signers.read_text(encoding="utf-8").strip() == expected,
            "signer_registry_mismatch")
    native_verify(payload, signature, principal, allowed_signers, revoked_keys)
    return record


def require_unconsumed_candidate(store, authorization_id):
    """Advisory isolated check; not atomic with operational execution."""
    from uuid import UUID
    require(str(UUID(authorization_id)) == authorization_id, "authorization_uuid")
    with store.transaction():
        require(store.read("authorization-" + authorization_id) is None,
                "already_consumed")


def validate_signed_candidate(payload, signature, instance, execution, registry,
                              expected_scope, parameter_bytes, allowed_signers,
                              revoked_keys):
    """Structural plus candidate signature checks; not an operational gate."""
    from validate import validate_record
    from trust import check_candidate_registry
    for name, record in (("instance", instance), ("execution", execution),
                         ("identity-registry", registry),
                         ("authorization", decode_record(payload))):
        validate_record(name, record)
    require(instance["instance_id"] == execution["instance_id"], "instance_binding")
    require(instance["repository_commit"] == execution["repository_commit"],
            "instance_revision")
    check_candidate_registry(instance, registry)
    return verify_candidate(payload, signature, execution, registry, expected_scope,
                            parameter_bytes, allowed_signers, revoked_keys)
