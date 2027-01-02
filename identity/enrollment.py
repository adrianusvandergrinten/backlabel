#!/usr/bin/env python3
"""Candidate proof-of-possession protocol; proof never grants authority."""
import json
import re
import secrets
import subprocess
from datetime import datetime, timedelta, timezone
from uuid import UUID

from trust import fingerprint
from validate_semantics import instant, require

NAMESPACE = "backlabel.enrollment"


def challenge(instance_id, public_key, now, lifetime_seconds=300):
    require(str(UUID(instance_id)) == instance_id, "instance_uuid")
    require(now.utcoffset() is not None, "timezone_required")
    require(1 <= lifetime_seconds <= 300, "challenge_lifetime")
    return {"nonce": secrets.token_hex(32), "instance_id": instance_id,
            "key_fingerprint": fingerprint(public_key),
            "expires_at": (now + timedelta(seconds=lifetime_seconds)).astimezone(
                timezone.utc).isoformat().replace("+00:00", "Z")}


def encode(record):
    require(set(record) == {"nonce", "instance_id", "key_fingerprint", "expires_at"},
            "challenge_fields")
    return (json.dumps(record, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True) + "\n").encode("ascii")


def verify_proof(record, expected_bytes, instance_id, public_key, signature, now):
    """Expected bytes must originate from a protected, unconsumed challenge store."""
    payload = encode(record)
    require(payload == expected_bytes, "challenge_mismatch")
    require(record["instance_id"] == instance_id, "challenge_instance")
    require(record["key_fingerprint"] == fingerprint(public_key), "challenge_key")
    require(re.fullmatch(r"[0-9a-f]{64}", record["nonce"]) is not None, "challenge_nonce")
    require(now < instant(record["expires_at"]) <= now + timedelta(seconds=300),
            "challenge_expired_or_excessive")
    # check-novalidate checks signature integrity but not identity; use a
    # temporary allowed-signers file to bind the exact expected public key.
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory(prefix="backlabel-enrollment-", dir="/tmp") as directory:
        allowed = Path(directory) / "allowed"
        allowed.write_text('enrollment namespaces="' + NAMESPACE + '" ' +
                           " ".join(public_key.split()) + "\n", encoding="utf-8")
        result = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(allowed),
             "-I", "enrollment", "-n", NAMESPACE, "-s", str(signature)],
            input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=15, check=False, cwd="/",
            env={"PATH": "/usr/bin", "LC_ALL": "C", "HOME": "/root"})
        require(result.returncode == 0, "proof_rejected")
    # No approval, enrollment, or challenge consumption occurs here.


def verify_and_consume_candidate(store, record, expected_bytes, instance_id,
                                 public_key, signature, now):
    """Isolated candidate only; expected challenge must be independently trusted."""
    with store.transaction():
        verify_proof(record, expected_bytes, instance_id, public_key, signature, now)
        store.consume("challenge", record["nonce"], instance_id)


def issue_candidate(store, instance_id, public_key, now):
    """Record an isolated issued challenge before returning its bytes."""
    record = challenge(instance_id, public_key, now)
    with store.transaction():
        name = "issued-" + record["nonce"]
        require(store.read(name) is None, "challenge_collision")
        store.write(name, record)
    return record


def consume_issued_candidate(store, record, instance_id, public_key, signature, now):
    require(re.fullmatch(r"[0-9a-f]{64}", record["nonce"]) is not None, "challenge_nonce")
    with store.transaction():
        issued = store.read("issued-" + record["nonce"])
        require(issued is not None, "challenge_not_issued")
        require(store.read("challenge-" + record["nonce"]) is None, "already_consumed")
        verify_proof(record, encode(issued), instance_id, public_key, signature, now)
        store.consume("challenge", record["nonce"], instance_id)
