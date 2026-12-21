"""Verify the original single-device Linux OpenZFS pool and its root dataset."""

from lurker_lab.common.records import sha256_file
from .linux_guard import root_path


def decode_zfs_pool(pool, provider_bytes, listing, status, datasets, *, file_vdev=None, mounted=True):
    import re

    if (not isinstance(pool, str) or re.fullmatch(r'lurker_[A-Za-z0-9_-]{1,120}', pool) is None
            or type(provider_bytes) is not int or provider_bytes <= 0 or type(mounted) is not bool
            or any(not isinstance(text, str) or not 0 < len(text) <= 16384 for text in (listing, status, datasets))):
        raise ValueError('The OpenZFS observation exceeds its fixture bounds')
    row = re.fullmatch(rf'{re.escape(pool)}\t([1-9][0-9]{{0,19}})\t([1-9][0-9]{{0,19}})\tONLINE\n', listing)
    mount_state = 'yes' if mounted else 'no'
    dataset = re.fullmatch(rf'{re.escape(pool)}\t([1-9][0-9]{{0,19}})\tlegacy\t{mount_state}\n', datasets)
    if row is None or dataset is None or not 0 < int(row[2]) <= provider_bytes:
        raise ValueError('The mounted OpenZFS pool lacks the original extent or its single legacy dataset')
    if any(int(value) >= 2**64 for value in (row[1], dataset[1])):
        raise ValueError('The OpenZFS pool or dataset identity exceeds its native bounds')
    lines = [line.split() for line in status.splitlines() if line.strip()]
    if (len(lines) != 7 or lines[:5] != [['pool:', pool], ['state:', 'ONLINE'], ['config:'],
                                      ['NAME', 'STATE', 'READ', 'WRITE', 'CKSUM'], [pool, 'ONLINE', '0', '0', '0']]
            or lines[6] != ['errors:', 'No', 'known', 'data', 'errors']
            or lines[5][1:] != ['ONLINE', '0', '0', '0']):
        raise ValueError('The OpenZFS pool does not contain one healthy native vdev')
    leaf = lines[5][0]
    if (file_vdev is None and re.fullmatch(r'/dev/[A-Za-z0-9_/-]{1,254}', leaf) is None
            or file_vdev is not None and leaf != file_vdev):
        raise ValueError('The OpenZFS pool has a different vdev path')
    return {'filesystem': 'zfs', 'pool_guid': row[1], 'dataset_guid': dataset[1],
            'filesystem_bytes': int(row[2]), 'vdev': lines[5][0]}


def protected_zfs_tool(name):
    from pathlib import Path
    import shutil

    if name not in ('zfs', 'zpool', 'zdb'):
        raise ValueError('The OpenZFS case requires a standard native utility')
    path = shutil.which(name, path='/usr/sbin:/usr/bin:/sbin:/bin')
    if path is None:
        raise ValueError(f'The native {name} tool is unavailable')
    return str(root_path(Path(path).resolve(strict=True), single=False))


def read_linux_zfs_pool(pool, provider, provider_bytes, block_device=None, *, mounted=True):
    import os
    import re
    import stat
    import subprocess

    if not isinstance(pool, str) or re.fullmatch(r'lurker_[A-Za-z0-9_-]{1,120}', pool) is None:
        raise ValueError('The OpenZFS pool name is outside this suite')
    node = os.lstat(provider)
    if block_device is None:
        if not stat.S_ISREG(node.st_mode) or node.st_nlink != 1 or node.st_size != provider_bytes:
            raise ValueError('The OpenZFS provider differs from the verified regular file')
    elif not stat.S_ISBLK(node.st_mode) or node.st_uid != 0 or node.st_rdev != block_device:
        raise ValueError('The OpenZFS provider differs from the verified block device')
    zpool, zfs = protected_zfs_tool('zpool'), protected_zfs_tool('zfs')

    def read(program, *args):
        result = subprocess.run([program, *args, pool], stdin=subprocess.DEVNULL, capture_output=True, check=False,
                                timeout=10, env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
        if result.returncode != 0 or result.stderr or not 0 < len(result.stdout) <= 16384:
            raise ValueError('The native OpenZFS observation did not complete')
        return result.stdout.decode('ascii', 'strict')

    listing = read(zpool, 'list', '-H', '-p', '-o', 'name,guid,size,health')
    # Some versions truncate long file names with -L. Check the recorded
    # absolute name for files. Resolve aliases only for block devices.
    topology = read(zpool, 'status', '-P' if block_device is None else '-LP')
    datasets = read(zfs, 'list', '-H', '-p', '-r', '-t', 'all', '-o', 'name,guid,mountpoint,mounted')
    file_vdev = provider if block_device is None else None
    facts = decode_zfs_pool(pool, provider_bytes, listing, topology, datasets, file_vdev=file_vdev, mounted=mounted)
    leaf = os.stat(facts.pop('vdev'))
    current = os.lstat(provider)
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_rdev, info.st_size, info.st_nlink)

    if identity(leaf) != identity(node) or identity(current) != identity(node):
        raise ValueError('The OpenZFS pool claims a different native vdev')
    return facts


def linux_zfs_identity(mount, mapper):
    if (mount['filesystem'] != 'zfs' or mount['source'] != mapper['name'] or mount['readonly'] or mapper['readonly']):
        raise ValueError('The OpenZFS mount is outside its original writable mapper')
    facts = read_linux_zfs_pool(mount['source'], mapper['path'], mapper['bytes'], mapper['block_device'])
    filesystem_id = facts['pool_guid'] + ':' + facts['dataset_guid']
    return facts | {'device': mapper['device'], 'mount_id': mount['mount_id'], 'filesystem_id': filesystem_id}


def require_zfs_tools(case, *, labels=True):
    tools = {}
    try:
        for name in ('zpool', 'zfs', 'zdb') if labels else ('zpool', 'zfs'):
            path = protected_zfs_tool(name)
            tools[name] = {'path': path, 'sha256': sha256_file(path)}
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-openzfs-tools', 'problem': str(error)})
    case.add_evidence('native-openzfs-tools', tools)
    case.check('native-openzfs-tools-ready', True)
