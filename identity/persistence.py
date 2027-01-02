#!/usr/bin/env python3
"""Candidate local persistence for isolated tests, not live state."""
import fcntl
import json
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from validate_semantics import require


class Store:
    def __init__(self, directory):
        require(os.geteuid() != 0, "non_root_store_required")
        require(not Path(directory).is_symlink(), "store_symlink")
        self.root = Path(directory).resolve(strict=True)
        require(self.root.is_relative_to(Path("/tmp").resolve()), "isolated_store_only")
        info = self.root.stat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o700, "unsafe_store")
        self.locked = False

    @contextmanager
    def transaction(self):
        require(not self.locked, "nested_transaction")
        fd = os.open(self.root / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                    "unsafe_lock")
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.locked = True
            yield self
        finally:
            self.locked = False
            os.close(fd)

    def path(self, name):
        require(self.locked, "transaction_required")
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", name) is not None, "invalid_record_name")
        return self.root / (name + ".json")

    def read(self, name):
        path = self.path(name)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                    "unsafe_record")
            from validate import unique_object, reject_constant
            value = json.load(stream, object_pairs_hook=unique_object,
                              parse_constant=reject_constant)
            require(isinstance(value, dict), "record_object_required")
            return value

    def write(self, name, record):
        path = self.path(name)
        require(isinstance(record, dict), "record_object_required")
        payload = json.dumps(record, sort_keys=True, allow_nan=False).encode() + b"\n"
        self.read(name)  # Reject unsafe existing record types before replacement.
        fd, temporary = tempfile.mkstemp(prefix=".candidate-", dir=self.root)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def consume(self, kind, identifier, binding):
        require(kind in ("authorization", "challenge"), "consumption_kind")
        name = kind + "-" + identifier
        require(self.read(name) is None, "already_consumed")
        self.write(name, {"binding": binding, "consumed": True})


    @contextmanager
    def guarded_update(self, binding):
        """Durable intent marker; never automatically roll back an interrupted update."""
        require(self.locked, "transaction_required")
        require(self.read("pending-update") is None, "interrupted_update")
        self.write("pending-update", {"binding": binding, "pending": True})
        yield
        path = self.path("pending-update")
        path.unlink()
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def require_clean(self):
        require(self.read("pending-update") is None, "interrupted_update")
