"""Identify a private FreeBSD ZFS dataset and its decrypted MD provider."""

import re

from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool


FREEBSD_VAULT_ZFS_POOL = r'lurker_[0-9]{1,10}_[0-9]{1,24}_[0-9]{1,20}'


def validate_freebsd_vault_pool(pool):
    if not isinstance(pool, str) or re.fullmatch(FREEBSD_VAULT_ZFS_POOL, pool) is None:
        raise ValueError('FreeBSD storage requires a Lurker-created ZFS pool name')


def decode_freebsd_zfs_filesystem(pool, size, provider, listing, topology, datasets, cache):
    validate_freebsd_vault_pool(pool)
    if cache.strip() != 'none':
        raise ValueError('FreeBSD ZFS requires a pool without a persistent cache file')
    facts = decode_zfs_pool(pool, size, listing.rstrip('\n') + '\n', topology, datasets.rstrip('\n') + '\n',
                            file_vdev=provider)
    return {'pool': pool, 'filesystem_id': facts.pop('dataset_guid'), **facts}


def read_freebsd_zfs_filesystem(pool, size, output, *, geli):
    validate_freebsd_vault_pool(pool)
    listing = output(['/sbin/zpool', 'list', '-H', '-p', '-o', 'name,guid,size,health', pool])
    topology = output(['/sbin/zpool', 'status', '-LP', pool])
    datasets = output(['/sbin/zfs', 'list', '-H', '-p', '-r', '-t', 'all', '-o', 'name,guid,mountpoint,mounted', pool])
    cache = output(['/sbin/zpool', 'get', '-H', '-o', 'value', 'cachefile', pool])
    pattern = r'/dev/md(?:0|[1-9][0-9]{0,7})' + (r'\.eli' if geli else '')
    leaves = [fields[0] for line in topology.splitlines()
              if (fields := line.split()) and re.fullmatch(pattern, fields[0])]
    if len(leaves) != 1:
        raise ValueError('FreeBSD ZFS requires one decrypted MD leaf')
    return decode_freebsd_zfs_filesystem(pool, size, leaves[0], listing, topology, datasets, cache)


def freebsd_vault_pool_exported(pool, output):
    validate_freebsd_vault_pool(pool)
    names = output(['/sbin/zpool', 'list', '-H', '-o', 'name']).splitlines()
    if (len(set(names)) != len(names)
            or any(re.fullmatch(r'[A-Za-z][A-Za-z0-9:_.-]{0,254}', name) is None for name in names)):
        raise ValueError('FreeBSD ZFS pool inventory is invalid')
    return pool not in names
