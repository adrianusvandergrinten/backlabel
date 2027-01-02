"""Privileged entrypoint bootstrap; standard library only until layout checks."""
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

ROOT = Path("/usr/local/lib/backlabel")


def checked(path, directory=False):
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not (stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022):
            raise ValueError("unsafe_install_ancestor")
    info = path.lstat()
    if not ((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022
            and (directory or info.st_nlink == 1)):
        raise ValueError("unsafe_install")


def check_manifest(root=ROOT):
    """Check all installed files before adding any application import directory."""
    manifest_path = root / "installation.json"
    checked(manifest_path)
    if manifest_path.stat().st_size > 1048576:
        raise ValueError("manifest_size")
    def unique(pairs):
        record = {}
        for key, value in pairs:
            if key in record:
                raise ValueError("duplicate_manifest_field")
            record[key] = value
        return record
    manifest = json.loads(manifest_path.read_bytes(), object_pairs_hook=unique)
    if set(manifest) != {"repository_commit", "files"} or not re.fullmatch(
            r"[0-9a-f]{40}", manifest["repository_commit"]):
        raise ValueError("manifest_fields")
    actual = {"backlabel.json"}
    checked(root / "backlabel.json")
    for folder in ("operational", "identity", "schemas", "system"):
        location = root / folder
        checked(location, True)
        for path in location.iterdir():
            checked(path)  # Reject symlinks, subdirectories (including pycache), etc.
            actual.add(str(path.relative_to(root)))
    if actual != set(manifest["files"]):
        raise ValueError("installation_file_set")
    if set(p.name for p in root.iterdir()) != {"operational", "identity", "schemas",
                                               "system", "backlabel.json", "installation.json"}:
        raise ValueError("installation_root_file_set")
    for name in sorted(actual):
        path = root / name
        if path.stat().st_size > 1048576 or hashlib.sha256(path.read_bytes()).hexdigest() != manifest["files"][name]:
            raise ValueError("installation_digest")
    return manifest


def bootstrap():
    if os.getuid() != 0 or os.geteuid() != 0 or not sys.flags.isolated or not sys.dont_write_bytecode:
        raise ValueError("protected_isolated_root_required")
    # The trusted interpreter and system site packages are installation
    # prerequisites. Repository/user site and environment imports are excluded.
    check_manifest()
    os.umask(0o077)
    os.chdir("/")
    os.environ.clear()
    os.environ.update(PATH="/usr/bin", LC_ALL="C", HOME="/root")
    sys.path[0:0] = [str(ROOT / "operational"), str(ROOT / "identity")]
