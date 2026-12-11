"""Bind a claimed OpenBSD file fixture to its live CRYPTO and FFS mount."""

import os
from pathlib import Path
import re
import stat

from lurker_lab.common.records import json_bytes
from .bsd_mounts import parse_native_mounts
from .linux_loop_identity import storage_source_record
from .mount_paths import open_mount_directory
from .openbsd_crypto_devices import FFS1_OFFSET, node_identity, raw_ffs1_identity, raw_ffs2_identity, vnode_backing_identity
from .openbsd_guard import guard_owner, root_path
from .openbsd_mount import observe_openbsd_mount


def crypto_volume(output, disk):
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if len(rows) != 3 or rows[0] != ["Volume", "Status", "Size", "Device"]:
        raise ValueError("Native bioctl did not report one CRYPTO volume and one member")
    _, volume, member = rows
    if (len(volume) != 6 or volume[0] != "softraid0" or not volume[1].isdigit()
            or volume[2] != "Online" or volume[4:] != [disk, "CRYPTO"]
            or len(member) != 6 or member[:2] != ["0", "Online"]):
        raise ValueError("Native bioctl did not report one online CRYPTO volume and one online member")
    match = re.fullmatch(r"<(vnd(?:0|[1-9][0-9]{0,4}))a>", member[-1])
    if match is None or any(re.fullmatch(r"[1-9][0-9]{0,19}", row) is None for row in (volume[3], member[2])):
        raise ValueError("Native CRYPTO member is not a sized file-backed vnode partition")
    return {"disk": disk, "member": match[1], "volume_bytes": int(volume[3]), "member_bytes": int(member[2])}


def native_mount_record(expected, lock, query):
    path = expected["mountpoint"]
    observation = observe_openbsd_mount({"schema": 1, "lock": lock, "path": path})
    names = ("source", "mountpoint", "filesystem", "readonly", "root")
    if (json_bytes({name: observation[name] for name in names}) != json_bytes({name: expected[name] for name in names})
            or expected["mount_id"] != "fsid:" + observation["fsid"]):
        raise ValueError("OpenBSD administrator FSID or root does not match the held login-user mount")
    rows = parse_native_mounts(query([str(root_path("/sbin/mount"))]), "OpenBSD")
    selected = [row for row in rows if row["target"] == path or row["source"] == expected["source"]]
    if (len(selected) != 1 or selected[0]["target"] != path or selected[0]["source"] != expected["source"]
            or selected[0]["type"] != "ffs" or "read-only" in selected[0]["flags"]):
        raise ValueError("OpenBSD kernel mount table does not identify one writable FFS mount on the CRYPTO disk")
    return observation


def observe_openbsd_crypto_chain(claim, expected_mount, query):
    """Use the original fixture claim and caller observation. Run only native reads."""
    lock = claim["lock"]
    path = Path(claim["image"])
    source = claim["source"]
    version = claim.get("filesystem", "ufs2")
    if (version not in ("ufs1", "ufs2") or str(path) != claim["image"] or not path.is_absolute() or path.name != "image"
            or expected_mount["mountpoint"] != claim["mountpoint"] or expected_mount["mountpoint"] == "/"
            or expected_mount["system"] != "OpenBSD" or expected_mount["filesystem"] != "ffs"
            or expected_mount["fsid_authority"] != "administrator" or expected_mount["readonly"] is not False
            or (source["uid"], source["mode"], source["links"]) != (lock["uid"], stat.S_IFREG | 0o600, 1)
            or expected_mount["root"]["uid"] != lock["uid"]):
        raise ValueError("OpenBSD CRYPTO observation requires its original private file and login-user mount")
    match = re.fullmatch(r"/dev/(sd(?:0|[1-9][0-9]{0,4}))a", expected_mount["source"])
    if match is None:
        raise ValueError("OpenBSD default FFS mount must come from a native softraid block partition")
    disk = match[1]
    bioctl = root_path("/sbin/bioctl")
    block_path = root_path("/dev", True) / (disk + "a")

    def storage_chain():
        crypto = crypto_volume(query([str(bioctl), "-i", disk]), disk)
        vnode = vnode_backing_identity(crypto["member"])
        if (vnode["source_device"], vnode["source_inode"]) != (source["device"], source["inode"]):
            raise ValueError("OpenBSD CRYPTO member refers to a different backing file")
        block = block_path.lstat()
        if (not stat.S_ISBLK(block.st_mode) or block.st_uid != 0 or block.st_mode & 0o022
                or block.st_rdev != expected_mount["root"]["device"]):
            raise ValueError("OpenBSD CRYPTO block device differs from the held FFS mount")
        read_superblock = raw_ffs1_identity if version == "ufs1" else raw_ffs2_identity
        filesystem = read_superblock(disk, block.st_rdev)
        if not 0 < filesystem["filesystem_bytes"] <= crypto["volume_bytes"] <= crypto["member_bytes"] <= source["bytes"]:
            raise ValueError("OpenBSD FFS, CRYPTO volume and backing file report inconsistent lengths")
        return {"crypto": crypto, "vnode": vnode, "ffs": filesystem, "block_identity": list(node_identity(block))}

    parent = open_mount_directory(str(path.parent))
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            if json_bytes(storage_source_record(os.fstat(descriptor))) != json_bytes(source):
                raise ValueError("OpenBSD file descriptor differs from its original fixture claim")
            before = native_mount_record(expected_mount, lock, query)
            chain = storage_chain()
            if (native_mount_record(expected_mount, lock, query) != before or storage_chain() != chain
                    or json_bytes(storage_source_record(os.stat(path.name, dir_fd=parent, follow_symlinks=False))) != json_bytes(source)
                    or json_bytes(storage_source_record(path.lstat())) != json_bytes(source)):
                raise ValueError("OpenBSD source, CRYPTO disk or FFS mount changed during observation")
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)
    guard_owner(lock)
    return {"system": "OpenBSD", "boot": lock["boot"], "image": str(path), "source": source,
            "mount": expected_mount, **chain}


def openbsd_chain_matches(chain, claim, boot):
    try:
        mount, crypto, vnode, ffs = (chain[name] for name in ('mount', 'crypto', 'vnode', 'ffs'))
        source = claim['source']
        version = claim.get('filesystem', 'ufs2')
        return (version in ('ufs1', 'ufs2') and chain['system'] == mount['system'] == 'OpenBSD' and chain['boot'] == boot
                and chain['image'] == claim['image'] and chain['source'] == source
                and mount['mountpoint'] == claim['mountpoint'] and mount['source'] == '/dev/' + crypto['disk'] + 'a'
                and mount['filesystem'] == 'ffs' and mount['readonly'] is False and mount['fsid_authority'] == 'administrator'
                and mount['root']['device'] == chain['block_identity'][4]
                and vnode['unit'] == crypto['member'] and vnode['authority'] == 'VNDIOCGET'
                and (vnode['source_device'], vnode['source_inode']) == (source['device'], source['inode'])
                and ffs['filesystem'] == version and (version != 'ufs1' or ffs['superblock_offset'] == FFS1_OFFSET)
                and re.fullmatch('[a-f0-9]{8}:[a-f0-9]{8}', ffs['id']) is not None
                and 0 < ffs['filesystem_bytes'] <= crypto['volume_bytes'] <= crypto['member_bytes'] <= source['bytes'])
    except (KeyError, IndexError, TypeError):
        return False
