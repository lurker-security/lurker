"""Verify native release of the OpenBSD file vault before removing it."""

from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references
from .openbsd_crypto_devices import vnode_backing_identity
from lurker_lab.common.openbsd_guard import root_path
from .openbsd_storage import parse_disks, vnode_nodes


def openbsd_crypto_released(claim, chain, query, *, additional_paths=()):
    for path in ('/sbin/mount', '/sbin/sysctl', '/sbin/vnconfig', '/bin/ps', '/usr/sbin/procmap', '/usr/bin/fstat'):
        root_path(path)

    def read(argv):
        result = query(argv)
        if result['exit'] != 0 or result['stderr']:
            raise ValueError('OpenBSD native release observation is unavailable')
        return result['stdout']

    mountpoint = claim['mountpoint']
    source = claim['source']
    disk = chain['crypto']['disk'] if chain is not None else None
    vnode = chain['vnode']['unit'] if chain is not None else None

    def check_mounts_and_disks():
        mounts = parse_native_mounts(read(['/sbin/mount']), 'OpenBSD')
        if any(row['target'] == mountpoint or row['target'].startswith(mountpoint + '/') for row in mounts):
            raise ValueError('OpenBSD original fixture mount remains live')
        disks = parse_disks(read(['/sbin/sysctl', '-n', 'hw.disknames']))
        if disk is not None and any(row['device'] == disk for row in disks):
            raise ValueError('OpenBSD original CRYPTO disk remains present')
        if not {row['device'] for row in disks if row['device'].startswith('vnd')} <= set(units):
            raise ValueError('OpenBSD vnode nodes omit a native kernel disk')

    units, nodes = vnode_nodes()
    if vnode is not None and vnode not in units:
        raise ValueError('OpenBSD original vnode unit cannot be observed')
    check_mounts_and_disks()

    def check_vnodes():
        for unit in units:
            row = read(['/sbin/vnconfig', '-l', unit])
            if row == unit + ': not in use\n':
                continue
            if not row.startswith(unit + ': ') or row.count('\n') != 1 or not row.endswith('\n'):
                raise ValueError('OpenBSD vnode status does not identify its requested unit')
            if unit == vnode:
                raise ValueError('OpenBSD original vnode unit remains active')
            current = vnode_backing_identity(unit)
            if source is not None and (current['source_device'], current['source_inode']) == (source['device'], source['inode']):
                raise ValueError('OpenBSD vnode still references the original container')

    check_vnodes()
    paths = [claim['source_parent'], mountpoint, *additional_paths]
    if source is not None:
        paths.append(claim['image'])
    processes = bsd_active_references(paths, query, 'OpenBSD', product_wide=False)
    if processes['processes']:
        raise ValueError('OpenBSD native processes still reference the closed fixture')
    if chain is not None and 'writer_pid' in chain:
        providers = ['/dev/' + disk + 'a', '/dev/r' + disk + 'a']
        rows = read(['/usr/bin/fstat', *providers]).splitlines()
        if not rows or rows[0].split() != ['USER', 'CMD', 'PID', 'FD', 'MOUNT', 'INUM', 'MODE', 'R/W', 'SZ|DV', 'NAME']:
            raise ValueError('OpenBSD exchange device references cannot be verified')
        if len(rows) != 1:
            raise ValueError('OpenBSD native processes still reference the closed exchange device')
    check_mounts_and_disks()
    check_vnodes()
    if vnode_nodes() != (units, nodes):
        raise ValueError('OpenBSD vnode inventory changed during release observation')
    return {'kernel_vnodes': 0, 'kernel_softraid': 0, 'process_references': 0,
            'vnode_units_examined': units, 'observed_processes': processes['observed_processes']}
