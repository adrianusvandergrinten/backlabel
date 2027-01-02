#!/usr/bin/env python3
"""Read-only trust candidate checks; no enrollment or activation."""
import base64
import hashlib
import os
import stat
import struct
from pathlib import Path

from validate_semantics import require, check_registry


def fingerprint(public_key):
    parts = public_key.split()
    require(len(parts) == 2 and parts[0] == "ssh-ed25519", "key_encoding")
    blob = base64.b64decode(parts[1], validate=True)
    # SSH wire encoding: string algorithm, string 32-byte public key.
    prefix = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32)
    require(blob.startswith(prefix) and len(blob) == len(prefix) + 32, "key_blob")
    require(base64.b64encode(blob).decode("ascii") == parts[1], "noncanonical_key")
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def check_candidate_registry(instance, registry):
    check_registry(instance, registry)
    seen = set()
    for entry in registry["identities"]:
        fp = fingerprint(entry["public_key"])
        require(fp == entry["fingerprint"], "fingerprint_mismatch")
        require(fp not in seen, "duplicate_key_material")
        seen.add(fp)
        if entry["key_purpose"] == "authorization":
            require(entry["identity_type"] == "human", "human_authorization_only")


def signer_line(entry):
    import re
    principal = entry["identity_id"]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+", principal) is not None, "principal")
    require(entry["identity_type"] == "human" and entry["status"] == "active"
            and entry["key_purpose"] == "authorization", "signer_not_eligible")
    require(fingerprint(entry["public_key"]) == entry["fingerprint"], "fingerprint_mismatch")
    return principal + ' namespaces="backlabel.authorization" ' + " ".join(entry["public_key"].split())


def allowed_signers_text(instance, registry):
    check_candidate_registry(instance, registry)
    entries = [e for e in registry["identities"] if e["status"] == "active"
               and e["key_purpose"] == "authorization"]
    require(len({e["identity_id"] for e in entries}) == len(entries), "ambiguous_active_key")
    return "".join(line + "\n" for line in sorted(map(signer_line, entries)))


def check_path(path, mode, directory, uid=0, gid=0):
    info = os.lstat(path)
    require((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)),
            "unexpected_path_type")
    require(info.st_uid == uid and info.st_gid == gid, "unexpected_owner")
    require(stat.S_IMODE(info.st_mode) == mode, "unexpected_mode")
    if not directory:
        require(info.st_nlink == 1, "unexpected_hardlinks")


def inspect_live_layout():
    """Point-in-time metadata inspection only; not a protected snapshot."""
    root = Path("/etc/backlabel")
    for path in (Path("/"), Path("/etc")):
        info = os.lstat(path)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022, "unsafe_ancestor")
    check_path(root, 0o755, True)
    check_path(root / "trust", 0o755, True)
    for name in ("identities.json", "allowed_signers", "revoked_keys"):
        check_path(root / "trust" / name, 0o644, False)


def candidate_snapshot(instance, registry, allowed_signers, revoked_keys, namespace, principal):
    """Check isolated trust inputs and return immutable bytes, not operational authority."""
    from validate import validate_record
    validate_record("instance", instance)
    validate_record("identity-registry", registry)
    check_candidate_registry(instance, registry)
    purpose = {"backlabel.authorization": "authorization",
               "backlabel.verification": "verification"}[namespace]
    entries = [e for e in registry["identities"] if e["identity_id"] == principal
               and e["status"] == "active" and e["key_purpose"] == purpose]
    require(len(entries) == 1, "unique_active_snapshot_key")
    entry = entries[0]
    expected = (principal + ' namespaces="' + namespace + '" '
                + " ".join(entry["public_key"].split())).encode()
    def read(path):
        require(os.geteuid() != 0, "non_root_snapshot_required")
        path = Path(path)
        require(path.resolve().is_relative_to(Path("/tmp")), "isolated_snapshot_only")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and not info.st_mode & 0o022,
                    "unsafe_snapshot_file")
            data = stream.read(1048577)
            require(len(data) <= 1048576, "snapshot_size")
            return data
    signers, krl = read(allowed_signers), read(revoked_keys)
    require(signers.strip() == expected, "snapshot_signer_mismatch")
    require(krl.startswith(b"SSHKRL\n\0"), "snapshot_krl_format")
    return signers, krl


from contextlib import contextmanager


@contextmanager
def assessed_candidate_files(instance, registry, allowed, revoked, namespace, principal):
    """Use copies of assessed bytes, not the original caller paths."""
    import tempfile
    signers, krl = candidate_snapshot(instance, registry, allowed, revoked, namespace, principal)
    with tempfile.TemporaryDirectory(prefix="backlabel-snapshot-", dir="/tmp") as directory:
        root = Path(directory)
        a, k = root / "allowed", root / "revoked"
        for path, data in ((a, signers), (k, krl)):
            with path.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
        yield a, k


def readiness_findings():
    """Read-only assessment; absence of findings is not operational authorization."""
    findings = []
    try:
        inspect_live_layout()
    except (OSError, ValueError):
        findings.append("protected_trust_layout_unverified")
    findings.extend(("protected_operational_candidate_not_deployed",
                     "privilege_separation_reference_verification_pending",
                     "independent_evidence_and_policy_unverified",
                     "power_loss_recovery_unverified",
                     "system_readiness_requires_separate_evidence"))
    return findings
