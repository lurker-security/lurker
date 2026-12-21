"""Bind frozen package bytes to the current native installer inventory."""

from pathlib import Path
import stat

from lurker_lab.common.packages import SUFFIX, target, validate_manifest
from lurker_lab.common.records import sha256_file
from lurker_lab.common.validation import digest, text
from . import (portable_arch, portable_deb, portable_dmg, portable_gentoo,
               portable_netbsd, portable_openbsd, portable_pkg, portable_rpm)


READERS = {
    "archlinux": portable_arch, "debian": portable_deb, "ubuntu": portable_deb,
    "fedora": portable_rpm, "opensuse": portable_rpm, "gentoo": portable_gentoo,
    "netbsd": portable_netbsd, "openbsd": portable_openbsd,
    "freebsd": portable_pkg, "dragonflybsd": portable_pkg, "macos": portable_dmg,
}


def verify_file(path, record):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_size != record["bytes"] or sha256_file(path) != record["sha256"]):
        raise ValueError("transferred package differs from its frozen bytes")


def inspect_assignment(root, record, identity, scratch, *, openbsd_relink=None):
    """Inspect one private copy before any installation or in-place execution."""
    host = identity.host_id
    expected = target(host)
    if (identity.system != expected["os"] or identity.arch != expected["arch"]
            or (expected["distribution"] and identity.distribution != expected["distribution"])
            or not expected.items() <= record.items()):
        raise ValueError("incompatible native package target")
    # A direct file has no declared version. Only the native reader can establish it.
    version = record["version"]
    validated = record if version is not None else dict(record, version="unknown")
    validate_manifest({"schema": 1, "packages": {host: validated}})
    path = Path(root) / record["path"]
    if path.parent.is_symlink() or not path.name.endswith(SUFFIX[host]):
        raise ValueError("invalid native package path")
    verify_file(path, record)
    scratch = Path(scratch)
    scratch.mkdir(mode=0o700)
    declared = record["product_commit"]
    options = {"relink": openbsd_relink} if host == "openbsd" and openbsd_relink else {}
    observed = READERS[host].inspect_package(path, identity, scratch, product_commit=declared, **options)
    verify_file(path, record)
    actual = text(observed["version"])
    if version is not None and actual != version:
        raise ValueError("native version differs from package manifest")
    revision = observed["product_commit"]
    if revision is not None:
        digest(revision, git=True)
        if declared is not None and revision != declared:
            raise ValueError("embedded product revision differs from package manifest")
    if (not isinstance(observed["files"], dict) or not observed["files"]
            or not isinstance(observed["native"], dict)):
        raise ValueError("native reader returned no usable package inventory")
    return dict(record, host=host, version=actual, product_commit=revision or declared,
                embedded_commit=revision, files=observed["files"], native=observed["native"])
