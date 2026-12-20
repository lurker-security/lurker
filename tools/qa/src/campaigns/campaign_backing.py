"""Own exactly one private, bounded full-storage mount on the Linux worker."""

import os
from pathlib import Path
import tempfile
from lurker_lab.common.scratch import scratch_root


def backing_id(root):
    """Reject stacked mounts, open vaults and substitutions before unmount."""
    rows = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    mounts = [row for row in rows if row[4] == str(root) or row[4].startswith(str(root) + "/")]
    if len(mounts) != 1:
        return None
    row = mounts[0]
    backing = root / "backing"
    if (row[4] != str(backing) or row[3] != "/" or row[row.index("-") + 1] != "tmpfs"
            or not {"nosuid", "nodev", "noexec"}.issubset(row[5].split(","))
            or root.is_symlink() or backing.is_symlink()):
        return None
    return row[0], row[2]


def mount_backing(case, identity, env, commands):
    root = Path(tempfile.mkdtemp(prefix="lurker-folder-fault-", dir=scratch_root()))
    backing = root / "backing"
    backing.mkdir(mode=0o700)
    case.add_evidence("full-storage-fixture", {"root": str(root)})
    options = f"size=16m,mode=0700,uid={identity.uid},gid={os.getegid()},nosuid,nodev,noexec"
    argv = [identity.sudo, "-n", "--", commands["mount"], "-t", "tmpfs", "-o", options, "tmpfs", str(backing)]
    case.cleanup = "unknown"
    result = case.operation("mount-backing", argv, case.work, env, timeout_seconds=60)
    if result["exit"] != 0 and not case.retained and not os.path.ismount(backing):
        backing.rmdir()
        root.rmdir()
        case.cleanup = "clean"
        case.block("setup", {"capability": "private-tmpfs", "log": result["published_log"]})
    stamp = backing_id(root)
    if result["exit"] != 0 or not stamp or case.retained:
        raise ValueError("cannot identify the new private tmpfs")
    return root, stamp


def release_backing(case, identity, env, commands, root, stamp):
    if not stamp or case.retained or backing_id(root) != stamp:
        return False
    backing = root / "backing"
    argv = [identity.sudo, "-n", "--", commands["umount"], str(backing)]
    result = case.cleanup_operation("unmount-backing", argv, case.work, env, timeout_seconds=60)
    return result["exit"] == 0 and not case.retained and not os.path.ismount(backing)
