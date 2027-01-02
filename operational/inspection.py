#!/usr/bin/env python3
"""Fixed inspection dispatch building block. Not an authorization entrypoint."""
import hashlib
import os
import stat
import subprocess
from pathlib import Path

PROCEDURE = "system.01"
OPERATION = "inspect"
SCRIPT = Path("/usr/local/lib/backlabel/system/inspect.sh")
ENVIRONMENT = {"PATH": "/usr/bin", "LC_ALL": "C", "HOME": "/root"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def protected_script(path, expected_digest):
    """Read root-controlled script bytes; reject writable or linked components."""
    require(path.is_absolute(), "absolute_path_required")
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022, "unsafe_script_ancestor")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and info.st_nlink == 1 and not info.st_mode & 0o022,
                "unsafe_script")
        data = stream.read(1048577)
    require(len(data) <= 1048576, "script_size")
    require(hashlib.sha256(data).hexdigest() == expected_digest, "script_digest")
    return data


def fixed_command(procedure, operation):
    require(procedure == PROCEDURE and operation == OPERATION, "operation_not_allowed")
    return ["/usr/bin/bash", "--noprofile", "--norc", "-s"]


def dispatch_internal(procedure, operation, expected_digest):
    """Internal primitive only. Never expose through sudo or an agent-facing CLI.

    A future protected gate must establish and consume authorization before
    invoking this function. The digest must come from protected policy.
    """
    require(os.geteuid() == 0, "privileged_broker_required")
    command = fixed_command(procedure, operation)
    data = protected_script(SCRIPT, expected_digest)
    result = subprocess.run(command, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, cwd="/", env=ENVIRONMENT,
                            timeout=120, check=False)
    return {"exit_status": result.returncode,
            "stdout": result.stdout, "stderr": result.stderr,
            "script_sha256": expected_digest}


if __name__ == "__main__":
    raise SystemExit("BLOCKED: protected authorization gate not implemented")
