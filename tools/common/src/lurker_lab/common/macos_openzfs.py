"""Audit the separate signed macOS zpool creator. Never use it for ordinary queries."""

from pathlib import Path
import re

from .formats.mach_o import inspect_macho


PREFIX = Path("/Library/Lurker/OpenZFS")
IDENTIFIER = "org.lurker.openzfs.create"
CAPABILITY = b"lurker-zpool-create-v1 zfs-2.4.1-p3\n"
VERSIONS = b"zfs-2.4.1-p3\nzfs-kmod-2.4.1-p3\n"


def signature_requirement(team):
    if not isinstance(team, str) or not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise ValueError("invalid OpenZFS package signing team")
    return (f'-R=identifier "{IDENTIFIER}" and anchor apple generic and certificate leaf[subject.OU] = "{team}" '
            'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists')


def check_linkage(program):
    native = inspect_macho(program)
    names = [item["name"] for item in native["libraries"]]
    if (native["filetype"] != 2 or native["rpaths"] or not names
            or any(not name.startswith(("/usr/lib/", "/System/Library/")) or ".." in Path(name).parts
                   for name in names)):
        raise ValueError("zpool creator requires static OpenZFS and only system dynamic libraries")
