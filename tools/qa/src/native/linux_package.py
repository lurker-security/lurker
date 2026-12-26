"""Verify the installed Linux package for directory campaigns."""

import hashlib
import json
import os
from pathlib import Path


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verified_package(prefix, commit):
    manifest = json.loads((prefix / "share/lurker/manifest.json").read_text())
    if manifest["source_commit"] != commit or manifest["os"] != "Linux":
        raise ValueError("Package source/OS differs from requested qualification")
    for name, expected in manifest["files"].items():
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe package inventory path")
        path = prefix / relative
        if "symlink" in expected:
            if not path.is_symlink() or os.readlink(path) != expected["symlink"]:
                raise ValueError("Package symlink differs: " + name)
        elif path.is_symlink() or digest(path) != expected["sha256"]:
            raise ValueError("Package file differs: " + name)
    return manifest
