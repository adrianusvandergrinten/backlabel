#!/usr/bin/python3 -IB
"""One no-argument privileged entrypoint, no installation or sudo policy changes."""
import os
import stat
import sys
from pathlib import Path


def main():
    expected = Path("/usr/local/lib/backlabel/operational/broker.py")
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
    uid = os.environ.get("SUDO_UID", "")
    if not uid.isascii() or not uid.isdecimal() or len(uid) > 10 or int(uid) <= 0:
        raise ValueError("designated_nonroot_caller_required")
    sys.path.insert(0, str(expected.parent))
    from launch import bootstrap
    bootstrap()
    from protocol import read_request, decode_bytes, reply
    from gate import execute_reviewed, verify_reviewed, require
    request = read_request()
    if request.get("action") == "execute":
        require(set(request) == {"action", "payload", "signature", "executor_signature"},
                "request_fields")
        result = execute_reviewed(decode_bytes(request["payload"]), decode_bytes(request["signature"]),
                                  decode_bytes(request["executor_signature"]), int(uid))
    elif request.get("action") == "verify":
        require(set(request) == {"action", "payload", "signature"}, "request_fields")
        result = verify_reviewed(decode_bytes(request["payload"]), decode_bytes(request["signature"]),
                                 int(uid))
    else:
        raise ValueError("unsupported_action")
    reply(result)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Private evidence stays private. No parser diagnostics or paths to caller.
        print("BLOCKED: broker request rejected; administrator review required", file=sys.stderr)
        sys.exit(1)
