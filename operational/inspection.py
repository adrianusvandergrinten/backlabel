#!/usr/bin/env python3
"""Fixed inspection dispatch; never expose this primitive through sudo."""
import hashlib
import os
import selectors
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

PROCEDURE = "system.01"
OPERATION = "inspect"
SCRIPT = Path("/usr/local/lib/backlabel/system/inspect.sh")
ENVIRONMENT = {"PATH": "/usr/bin", "LC_ALL": "C", "HOME": "/root"}
LIMIT = 1048576
TIMEOUT = 120


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def protected_script(path, expected_digest):
    require(path.is_absolute(), "absolute_path_required")
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022, "unsafe_script_ancestor")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1 and not info.st_mode & 0o022,
                "unsafe_script")
        data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT, "script_size")
    require(hashlib.sha256(data).hexdigest() == expected_digest, "script_digest")
    return data


def fixed_command(procedure, operation):
    require(procedure == PROCEDURE and operation == OPERATION, "operation_not_allowed")
    return ["/usr/bin/bash", "--noprofile", "--norc", "-s"]


def bounded_run(command, data, limit=LIMIT, timeout=TIMEOUT):
    """Stream both pipes, cap each independently; kill the process group on failure."""
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    reason = "exited"
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryFile() as source:
        source.write(data)
        source.seek(0)
        with subprocess.Popen(command, stdin=source, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, cwd="/", env=ENVIRONMENT,
                              start_new_session=True) as proc:
            try:
                with selectors.DefaultSelector() as selector:
                    for name in buffers:
                        stream = getattr(proc, name)
                        selector.register(stream, selectors.EVENT_READ, name)
                    while selector.get_map():
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            reason = "timeout"
                            break
                        for key, _ in selector.select(remaining):
                            chunk = os.read(key.fd, 65536)
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            buffer = buffers[key.data]
                            room = limit - len(buffer)
                            buffer.extend(chunk[:room])
                            if len(chunk) > room:
                                reason = "output_limit"
                                break
                        if reason != "exited":
                            break
                if reason == "exited":
                    try:
                        proc.wait(timeout=max(0, deadline - time.monotonic()))
                    except subprocess.TimeoutExpired:
                        reason = "timeout"
            finally:
                # Also clean up descendants that retained no pipe descriptors.
                # A trusted inspection script must not intentionally daemonize.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
    return {"exit_status": proc.returncode, "termination": reason,
            **{name: bytes(value) for name, value in buffers.items()}}


def dispatch_internal(procedure, operation, expected_digest, before_launch=None):
    require(os.geteuid() == 0, "privileged_broker_required")
    command = fixed_command(procedure, operation)
    data = protected_script(SCRIPT, expected_digest)
    if before_launch is not None:
        before_launch()
    result = bounded_run(command, data)
    return {**result, "script_sha256": expected_digest}


if __name__ == "__main__":
    raise SystemExit("BLOCKED: internal primitive only")
