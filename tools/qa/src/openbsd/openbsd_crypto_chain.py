"""Bind a claimed OpenBSD file fixture to its live CRYPTO disk and mount."""

import os
from pathlib import Path
import re
import stat

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import open_mount_directory
from .openbsd_crypto_devices import FFS1_OFFSET, node_identity, raw_ffs1_identity, raw_ffs2_identity, vnode_backing_identity
from .openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS, openbsd_exchange_filesystem
from lurker_lab.common.openbsd_guard import guard_owner, root_path
from .openbsd_mount import observe_openbsd_mount


def crypto_volume(output, disk, *, member_type='vnd'):
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if len(rows) != 3 or rows[0] != ["Volume", "Status", "Size", "Device"]:
        raise ValueError("Native bioctl did not report one CRYPTO volume and one member")
    _, volume, member = rows
    if (len(volume) != 6 or volume[0] != "softraid0" or not volume[1].isdigit()
            or volume[2] != "Online" or volume[4:] != [disk, "CRYPTO"]
            or len(member) != 6 or member[:2] != ["0", "Online"]):
        raise ValueError("Native bioctl did not report one online CRYPTO volume and one online member")
    if member_type not in {'vnd', 'sd'}:
        raise ValueError("Native CRYPTO member type is unknown")
    match = re.fullmatch(rf"<({member_type}(?:0|[1-9][0-9]{{0,4}}))a>", member[-1])
    if match is None or any(re.fullmatch(r"[1-9][0-9]{0,19}", row) is None for row in (volume[3], member[2])):
        raise ValueError("Native CRYPTO member is not a sized partition of the assigned type")
    return {"disk": disk, "member": match[1], "volume_bytes": int(volume[3]), "member_bytes": int(member[2])}


def openbsd_crypto_exchange_disk(output, source, vnode_identity=vnode_backing_identity):
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if not rows or rows[0] != ['Volume', 'Status', 'Size', 'Device']:
        raise ValueError('OpenBSD cannot read the native CRYPTO controller inventory')
    disks = []
    for row, member in zip(rows[1:], rows[2:]):
        if len(row) != 6 or row[0] != 'softraid0' or row[5] != 'CRYPTO':
            continue
        volume = re.fullmatch(r'sd(?:0|[1-9][0-9]{0,4})', row[4])
        vnode = re.fullmatch(r'<(vnd(?:0|[1-9][0-9]{0,4}))a>', member[-1])
        if volume is not None and vnode is not None:
            facts = vnode_identity(vnode[1])
            if (facts['source_device'], facts['source_inode']) == (source['device'], source['inode']):
                disks.append(volume[0])
    if len(disks) != 1:
        raise ValueError('OpenBSD cannot bind one CRYPTO disk to the original FUSE vault')
    return disks[0]


def writable_mount_flags(expected, query):
    path = expected["mountpoint"]
    rows = parse_native_mounts(query([str(root_path("/sbin/mount"))]), "OpenBSD")
    selected = [row for row in rows if row['target'] == path or
                expected['filesystem'] != 'fuse' and row['source'] == expected['source']]
    if (len(selected) != 1 or selected[0]["target"] != path or selected[0]["source"] != expected["source"]
            or selected[0]["type"] != expected['filesystem'] or "read-only" in selected[0]["flags"]):
        raise ValueError("OpenBSD kernel mount table does not identify the original writable mount")
    return selected[0]["flags"]


def synchronous_ffs(flags):
    return isinstance(flags, list) and 'synchronous' in flags and 'read-only' not in flags


def native_mount_record(expected, lock, query, *, allow_confirmed_reboot=False):
    request = {"schema": 1, "lock": lock, "path": expected["mountpoint"]}
    guard_options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
    observation = observe_openbsd_mount(request, **guard_options)
    names = ("source", "mountpoint", "filesystem", "readonly", "root")
    if (json_bytes({name: observation[name] for name in names}) != json_bytes({name: expected[name] for name in names})
            or expected["mount_id"] != "fsid:" + observation["fsid"]):
        raise ValueError("OpenBSD administrator FSID or root does not match the held login-user mount")
    return observation | {"flags": writable_mount_flags(expected, query)}


def observe_openbsd_crypto_chain(claim, expected_mount, query, *, boot=None):
    """Use the original fixture claim and caller observation. Run only native reads."""
    lock = claim["lock"]
    path = Path(claim["image"])
    source = claim["source"]
    version = claim.get("filesystem", "ufs2")
    exchange = version in OPENBSD_EXCHANGE_TOOLS
    if (version not in ("ufs1", "ufs2", *OPENBSD_EXCHANGE_TOOLS) or str(path) != claim["image"] or not path.is_absolute() or path.name != "image"
            or expected_mount["mountpoint"] != claim["mountpoint"] or expected_mount["mountpoint"] == "/"
            or expected_mount["system"] != "OpenBSD" or expected_mount["filesystem"] != ('fuse' if exchange else 'ffs')
            or expected_mount["fsid_authority"] != "administrator" or expected_mount["readonly"] is not False
            or (source["uid"], source["mode"], source["links"]) != (lock["uid"], stat.S_IFREG | 0o600, 1)
            or expected_mount["root"]["uid"] != lock["uid"]):
        raise ValueError("OpenBSD CRYPTO observation requires its original private file and login-user mount")
    bioctl = root_path("/sbin/bioctl")

    def native(argv):
        result = query(argv)
        if result['exit'] != 0 or result['stderr']:
            raise ValueError('OpenBSD native CRYPTO observation did not complete')
        return result['stdout']

    if exchange:
        if expected_mount['source'] != 'fusefs':
            raise ValueError('OpenBSD FUSE requires its native mount source')
        disk = openbsd_crypto_exchange_disk(native([str(bioctl), '-i', 'softraid0']), source)
    else:
        match = re.fullmatch(r"/dev/(sd(?:0|[1-9][0-9]{0,4}))a", expected_mount["source"])
        if match is None:
            raise ValueError("OpenBSD default FFS mount must come from a native softraid block partition")
        disk = match[1]
    block_path = root_path("/dev", True) / (disk + "a")

    def storage_chain():
        crypto = crypto_volume(native([str(bioctl), "-i", disk]), disk)
        vnode = vnode_backing_identity(crypto["member"])
        if (vnode["source_device"], vnode["source_inode"]) != (source["device"], source["inode"]):
            raise ValueError("OpenBSD CRYPTO member refers to a different backing file")
        block = block_path.lstat()
        if (not stat.S_ISBLK(block.st_mode) or block.st_uid != 0 or block.st_mode & 0o022
                or not exchange and block.st_rdev != expected_mount["root"]["device"]):
            raise ValueError("OpenBSD CRYPTO block device differs from the held mount")
        if exchange:
            facts = openbsd_exchange_filesystem(version, str(block_path), claim['mountpoint'], lock['uid'], claim['gid'],
                                                crypto['volume_bytes'], native)
            filesystem = facts['filesystem']
            native_filesystem = {version: filesystem, 'partition': facts['partition'], 'writer_pid': facts['writer_pid']}
        else:
            read_superblock = raw_ffs1_identity if version == "ufs1" else raw_ffs2_identity
            filesystem = read_superblock(disk, block.st_rdev)
            native_filesystem = {'ffs': filesystem}
        if not 0 < filesystem["filesystem_bytes"] <= crypto["volume_bytes"] <= crypto["member_bytes"] <= source["bytes"]:
            raise ValueError("OpenBSD filesystem, CRYPTO volume and backing file report inconsistent lengths")
        return {"crypto": crypto, "vnode": vnode, "block_identity": list(node_identity(block)), **native_filesystem}

    reboot = {'allow_confirmed_reboot': True} if boot is not None else {}
    parent = open_mount_directory(str(path.parent))
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            if json_bytes(storage_source_record(os.fstat(descriptor))) != json_bytes(source):
                raise ValueError("OpenBSD file descriptor differs from its original fixture claim")
            before = native_mount_record(expected_mount, lock, native, **reboot)
            chain = storage_chain()
            if (native_mount_record(expected_mount, lock, native, **reboot) != before or storage_chain() != chain
                    or json_bytes(storage_source_record(os.stat(path.name, dir_fd=parent, follow_symlinks=False))) != json_bytes(source)
                    or json_bytes(storage_source_record(path.lstat())) != json_bytes(source)):
                raise ValueError("OpenBSD source, CRYPTO disk or mount changed during observation")
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)
    guard_owner(lock, **reboot)
    return {"system": "OpenBSD", "boot": boot or lock["boot"], "image": str(path), "source": source,
            "mount": expected_mount, "mount_flags": before["flags"], **chain}


def openbsd_chain_matches(chain, claim, boot):
    try:
        mount, crypto, vnode = (chain[name] for name in ('mount', 'crypto', 'vnode'))
        source = claim['source']
        version = claim.get('filesystem', 'ufs2')
        exchange = version in OPENBSD_EXCHANGE_TOOLS
        filesystem = chain[version if exchange else 'ffs']
        if exchange:
            source_name = 'fusefs'
            mount_type = 'fuse'
            serial = r'[a-f0-9]{16}' if version == 'ntfs' else r'[a-f0-9]{8}'
            matches = (type(chain['writer_pid']) is int and chain['writer_pid'] > 0
                       and chain['partition']['offset_bytes'] == 64 * 512 and chain['partition']['sector_bytes'] == 512
                       and filesystem['filesystem_bytes'] <= chain['partition']['length_bytes'] == crypto['volume_bytes'] - 64 * 512
                       and re.fullmatch(serial, filesystem['filesystem_id']) is not None)
        else:
            source_name = '/dev/' + crypto['disk'] + 'a'
            mount_type = 'ffs'
            matches = (synchronous_ffs(chain['mount_flags'])
                       and mount['root']['device'] == chain['block_identity'][4]
                       and (version != 'ufs1' or filesystem['superblock_offset'] == FFS1_OFFSET)
                       and re.fullmatch('[a-f0-9]{8}:[a-f0-9]{8}', filesystem['id']) is not None)
        return (version in ('ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS) and chain['system'] == mount['system'] == 'OpenBSD' and chain['boot'] == boot
                and chain['image'] == claim['image'] and chain['source'] == source
                and mount['mountpoint'] == claim['mountpoint'] and mount['source'] == source_name
                and mount['filesystem'] == mount_type and mount['readonly'] is False and mount['fsid_authority'] == 'administrator'
                and vnode['unit'] == crypto['member'] and vnode['authority'] == 'VNDIOCGET'
                and (vnode['source_device'], vnode['source_inode']) == (source['device'], source['inode'])
                and filesystem['filesystem'] == version and matches
                and 0 < filesystem['filesystem_bytes'] <= crypto['volume_bytes'] <= crypto['member_bytes'] <= source['bytes'])
    except (KeyError, IndexError, TypeError):
        return False
