"""Verify a private NetBSD ZFS pool on its original native device."""

import os
from pathlib import Path
import re
import stat

from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool
from .netbsd_guard import root_path


def enable_cgd_zfs(case, identity, environment, *, after_reboot=False):
    """Load the NetBSD CGD prerequisite before we take the storage inventory."""
    profile = case.recipe['parameters']['profile']
    if (identity.system != 'NetBSD' or case.recipe['id'] not in {'V01', 'N06'}
            or profile['backend'] != 'cgd' or profile['filesystem'] != 'zfs'):
        raise ValueError('An assigned NetBSD ZFS vault is required.')
    script = """modules=$(/sbin/modstat)
test -n "$modules"
if ! echo "$modules" | /usr/bin/grep -q '^zfs[[:space:]]'; then
    /sbin/modload zfs
fi
/sbin/zpool list -o name"""
    result = case.operation('reboot-enable-netbsd-zfs' if after_reboot else 'enable-netbsd-zfs',
                            [identity.sudo, '-n', '/bin/sh', '-ec', script], case.work, environment, timeout_seconds=30)
    if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
        if after_reboot:
            case.check('original-reboot-resources-released', False)
        case.block('setup', {'capability': 'netbsd.zfs-module'})


def netbsd_zfs_pool_names(output):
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
    return netbsd_zfs_identity(pool, claim['source']['bytes'], (claim['unit'] + 'd',), output, mounted=mounted)


def netbsd_zfs_identity(pool, provider_bytes, expected_leaves, output, *, mounted):
    listing = output(['/sbin/zpool', 'list', '-H', '-p', '-o', 'name,guid,size,health', pool])
    status = output(['/sbin/zpool', 'status', pool])
    datasets = output(['/sbin/zfs', 'list', '-H', '-p', '-r', '-t', 'all', '-o', 'name,guid,mountpoint,mounted', pool])
    if output(['/sbin/zpool', 'get', '-H', '-o', 'value', 'cachefile', pool]) != 'none\n':
        raise ValueError('NetBSD ZFS fixture has a persistent cache file')
    topology = '\n'.join(line for line in status.splitlines() if line.strip() != 'scan: none requested')
    leaves = [fields[0] for line in topology.splitlines() if (fields := line.split()) and fields[0] in expected_leaves]
    if len(leaves) != 1:
        raise ValueError('NetBSD ZFS pool does not identify the original vdev')
    return decode_zfs_pool(pool, provider_bytes, listing, topology, datasets, file_vdev=leaves[0], mounted=mounted)


def validate_netbsd_cgd_pool_name(pool):
    if not isinstance(pool, str) or re.fullmatch(r'lurker_[0-9]{1,10}-[0-9]{1,24}-[0-9]{1,20}', pool) is None:
        raise ValueError('NetBSD CGD requires a Lurker-created ZFS pool name')


def netbsd_cgd_zfs_device(pool):
    validate_netbsd_cgd_pool_name(pool)
    directory = root_path('/var/run/lurker-run/0/bsd/zfs-' + pool, True)
    link = directory / 'device'
    before = link.lstat()
    candidate = os.readlink(link)
    if (stat.S_IMODE(directory.lstat().st_mode) != 0o700 or not stat.S_ISLNK(before.st_mode)
            or before.st_uid != 0 or before.st_gid != 0 or before.st_nlink != 1
            or re.fullmatch(r'/dev/cgd(?:0|[1-9][0-9]{0,4})a', candidate) is None
            or not os.path.samestat(link.lstat(), before)):
        raise ValueError('NetBSD ZFS import link does not identify one original CGD slice')
    return Path(candidate), link


def require_netbsd_zfs_export(pool, output):
    validate_netbsd_cgd_pool_name(pool)
    if pool in netbsd_zfs_pool_names(output) or os.path.lexists('/var/run/lurker-run/0/bsd/zfs-' + pool):
        raise ValueError('NetBSD CGD ZFS pool or its scoped import directory is still active')


def normal_reboot_import(history, pool):
    validate_netbsd_cgd_pool_name(pool)
    arguments = [line.split()[1:] for line in history.splitlines()
                 if re.match(r'^\d{4}-\d{2}-\d{2}\.\d{2}:\d{2}:\d{2} zpool (?:import|export) ', line)]
    directory = '/var/run/lurker-run/0/bsd/zfs-' + pool
    opening = ['zpool', 'import', '-d', directory, '-N', '-o', 'cachefile=none', '-o', 'readonly=off', pool]
    # N06 creates a fresh pool. A later normal reopen cannot excuse an earlier forced import.
    return (arguments[-2:] == [['zpool', 'export', pool], opening]
            and all(command == opening for command in arguments if command[1] == 'import'))
