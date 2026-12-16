"""Observe NetBSD FFS identity and check an admitted CGD mount's WAPBL state."""

import re


def ffs_superblock_identity(output, device, *, provider="cgd", filesystem="ufs2"):
    if provider not in {"cgd", "vnd"} or not re.fullmatch(rf"/dev/r{provider}(?:0|[1-9][0-9]{{0,4}})d", device):
        raise ValueError("FFS superblock query requires its assigned NetBSD raw provider")
    if filesystem not in {"ufs1", "ufs2"}:
        raise ValueError("NetBSD FFS requires its specified filesystem version")
    label, offset, expected_magic = ("FFSv1", 8192, "11954") if filesystem == "ufs1" else ("FFSv2", 65536, "19540119")
    lines = output.splitlines()
    ids = re.findall(rf"^superblock location[ \t]+{offset}[ \t]+id[ \t]+\[ ([a-f0-9]{{1,8}}) ([a-f0-9]{{1,8}}) \]$", output, re.M)
    magic = re.findall(r"^magic[ \t]+([a-f0-9]+)[ \t]+time[ \t]+", output, re.M)
    if (len(lines) < 3 or lines[0] != "file system: " + device or lines[1].split() != ["format", label]
            or len(ids) != 1 or magic != [expected_magic] or not any(int(value, 16) for value in ids[0])):
        raise ValueError(f"Native NetBSD source does not have one identifiable {label} superblock")
    return {"filesystem": filesystem, "filesystem_id": ":".join(ids[0]), "superblock_offset": offset}


def ffs_mount_record(rows, descriptor):
    root = descriptor["mountpoint"]
    matches = [row for row in rows if row["target"] == root]
    if (descriptor["system"] != "NetBSD" or descriptor["filesystem"] != "ffs"
            or descriptor["fsid_authority"] != "descriptor" or descriptor["readonly"] is not False
            or len(matches) != 1):
        raise ValueError("The held NetBSD directory does not identify a writable FFS mount")
    mounted = matches[0]
    if (mounted["type"] != "ffs" or mounted["source"] != descriptor["source"]
            or "log" not in mounted["flags"] or "read-only" in mounted["flags"]
            or sum(row["source"] == mounted["source"] for row in rows) != 1):
        raise ValueError("Native mount does not identify one writable FFS source with active WAPBL")
    return mounted
