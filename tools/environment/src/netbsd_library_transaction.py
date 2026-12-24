"""Validate the fixed native targets and byte identities for library recovery."""

from pathlib import PurePosixPath
import re


NAMES = ("libpuffs.so.2", "libperfuse.so.0", "librefuse.so.2")
BACKUPS = "/srv/build/lurker/protected/lab/install-backups/netbsd-fuse"


def validate(record):
    if record.get("schema") != 1 or record.get("role") != "netbsd-fuse" or set(record["libraries"]) != set(NAMES):
        raise ValueError("invalid NetBSD native library transaction identity")
    for name, item in record["libraries"].items():
        target = PurePosixPath(item["target"])
        if str(target.parent) != "/usr/lib" or not re.fullmatch(re.escape(name) + r"(?:\.[0-9]+)*", target.name):
            raise ValueError("NetBSD library transaction has an unexpected native target")
        if item["alias"] != "/usr/lib/" + name:
            raise ValueError("NetBSD library transaction has an unexpected native alias")
        for key in ("before_sha256", "after_sha256"):
            if not re.fullmatch(r"[a-f0-9]{64}", item[key]):
                raise ValueError("NetBSD library transaction has an invalid digest")
        if item["backup"] != BACKUPS + "/" + item["before_sha256"]:
            raise ValueError("NetBSD library transaction has an unexpected backup path")
        mode, gid = item["mode"], item["gid"]
        if (not isinstance(mode, int) or isinstance(mode, bool) or mode < 0 or mode > 0o777 or mode & 0o222 or mode & 0o444 != 0o444
                or not isinstance(gid, int) or isinstance(gid, bool) or gid < 0 or type(item["uid"]) is not int or item["uid"] != 0):
            raise ValueError("NetBSD library transaction lacks protected original permissions")
    return record


def rollback_selection(record, observed):
    """Reconcile actual bytes before deciding which original files to restore."""
    validate(record)
    if set(observed) != set(NAMES):
        raise ValueError("NetBSD library recovery has an incomplete native inventory")
    restore = []
    for name in NAMES:
        item = record["libraries"][name]
        if observed[name] == item["before_sha256"]:
            continue
        if observed[name] != item["after_sha256"]:
            raise ValueError("NetBSD native library changed outside its retained transaction")
        restore.append(name)
    return restore
