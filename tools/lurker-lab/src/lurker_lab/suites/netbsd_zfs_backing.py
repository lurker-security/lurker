"""Verify a private NetBSD ZFS pool on its original vnode."""

import re

from .linux_zfs_identity import decode_zfs_pool


def netbsd_zfs_pool_names(output):
    # The native scripted zpool list returns 127 when there are no pools.
    listing = output(['/sbin/zpool', 'list', '-o', 'name'])
    if listing == 'no pools available\n':
        return set()
    header, *rows = listing.splitlines()
    names = {row.strip() for row in rows}
    if (header.strip() != 'NAME' or not names or len(names) != len(rows)
            or any(re.fullmatch(r'[A-Za-z][A-Za-z0-9:_.-]{0,254}', name) is None for name in names)):
        raise ValueError('NetBSD ZFS pool inventory has an unexpected format')
    return names


def netbsd_zfs_pool(claim, output, *, mounted):
    pool = 'lurker_qa_' + claim['transaction']
    listing = output(['/sbin/zpool', 'list', '-H', '-p', '-o', 'name,guid,size,health', pool])
    status = output(['/sbin/zpool', 'status', pool])
    datasets = output(['/sbin/zfs', 'list', '-H', '-p', '-r', '-t', 'all', '-o', 'name,guid,mountpoint,mounted', pool])
    if output(['/sbin/zpool', 'get', '-H', '-o', 'value', 'cachefile', pool]) != 'none\n':
        raise ValueError('NetBSD ZFS fixture has a persistent cache file')
    topology = '\n'.join(line for line in status.splitlines() if line.strip() != 'scan: none requested')
    return decode_zfs_pool(pool, claim['source']['bytes'], listing, topology, datasets,
                           file_vdev=claim['unit'] + 'd', mounted=mounted)
