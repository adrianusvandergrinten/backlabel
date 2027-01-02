#!/usr/bin/python3 -IB
"""Trusted human administrative entrypoint. NEVER delegate this command."""
import os
import stat
import sys
from pathlib import Path


def main():
    expected = Path("/usr/local/lib/backlabel/operational/admin.py")
    if (Path(__file__) != expected or os.getuid() != 0 or os.geteuid() != 0
            or not sys.flags.isolated or not sys.dont_write_bytecode or len(sys.argv) != 1):
        raise ValueError("protected_entrypoint_required")
    for path in (*reversed(expected.parents), expected, expected.with_name("launch.py")):
        info = path.lstat()
        directory = path in expected.parents
        if not ((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
                and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022
                and (directory or info.st_nlink == 1)):
            raise ValueError("unsafe_install")
    sys.path.insert(0, str(expected.parent))
    from launch import bootstrap
    bootstrap()
    from protocol import read_request, reply, decode_bytes
    import gate
    from trust_lifecycle import issue_challenge, apply_transaction, recover_transaction
    request = read_request()
    action = request.get("action")
    fields = {
        "challenge": {"instance_id", "public_key"},
        "trust": {"payload", "signature", "proofs", "confirmation"},
        "recover-trust": {"confirmation"},
        "recover-execution": {"confirmation"},
        "revoke": {"payload", "signature"},
        "verify": {"payload", "signature"},
    }
    gate.require(action in fields and set(request) == fields[action] | {"action"}, "request_fields")
    if action == "challenge":
        result = issue_challenge(request["instance_id"], request["public_key"])
    elif action == "trust":
        proofs = request["proofs"]
        for proof in proofs.values():
            proof["signature"] = decode_bytes(proof["signature"])
        result = apply_transaction(decode_bytes(request["payload"]), decode_bytes(request["signature"]),
                                   proofs, request["confirmation"])
    elif action == "recover-trust":
        result = recover_transaction(request["confirmation"])
    elif action == "recover-execution":
        result = gate.recover_execution(request["confirmation"])
    elif action == "revoke":
        result = gate.revoke_approval(decode_bytes(request["payload"]), decode_bytes(request["signature"]))
    else:
        result = gate.verify_reviewed(decode_bytes(request["payload"]), decode_bytes(request["signature"]))
    reply(result)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("BLOCKED: administrative request rejected; inspect private state", file=sys.stderr)
        sys.exit(1)
