#!/usr/bin/env python3
"""Authenticated synthetic verification; caller trust is not operational trust."""
import re
from validate import validate_record
from validate_authority import decode_record, native_verify
from validate_semantics import require
from trust import fingerprint

NAMESPACE = "backlabel.verification"


def verify_candidate(payload, signature, registry, allowed_signers, revoked_keys):
    record = decode_record(payload)
    validate_record("verification", record)
    principal = record["verifier_identity"]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+", principal) is not None, "invalid_verifier")
    entries = [e for e in registry["identities"]
               if e["identity_id"] == principal and e["status"] == "active"
               and e["key_purpose"] == "verification"
               and e["instance_id"] == record["instance_id"]]
    require(len(entries) == 1, "unique_active_verifier_required")
    entry = entries[0]
    require(fingerprint(entry["public_key"]) == entry["fingerprint"], "fingerprint_mismatch")
    expected = principal + ' namespaces="backlabel.verification" ' + " ".join(entry["public_key"].split())
    require(allowed_signers.read_text(encoding="utf-8").strip() == expected,
            "verifier_registry_mismatch")
    native_verify(payload, signature, principal, allowed_signers, revoked_keys,
                  namespace=NAMESPACE)
    return record
