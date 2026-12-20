"""Verify the original DragonFly mount, mapper and vnode resources are released."""

import os
from pathlib import Path
import re
import struct

from lurker_lab.suites.bsd.bsd_processes import active_references
from .dragonfly_luks1_chain import dragonfly_owned_sessions, dragonfly_storage_read
from .dragonfly_state import parse_disks
from .dragonfly_vnode_identity import read_dragonfly_vnode
from lurker_lab.suites.freebsd.freebsd_state import parse_mounts
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.suites.packages.pkg_guard import root_path


def dragonfly_mapper_names(content):
    if content.strip() == 'No devices found':
        return set()
    lines = content.splitlines()
    if not 1 <= len(lines) <= 4096:
        raise ValueError('DragonFly mapper inventory is empty or exceeds its bound')
    names = set()
    for line in lines:
        row = re.fullmatch(r'([A-Za-z0-9_.+-]+)\s+\([0-9]{1,10},\s*[0-9]{1,10}\)', line.strip())
        if row is None or row[1] in names:
            raise ValueError('DragonFly mapper inventory is ambiguous')
        names.add(row[1])
    return names


def dragonfly_storage_released(claim, chain, query):
    target = claim['mountpoint']
    original_source = claim['source']
    original_vnodes = set() if chain is None else {chain['vnode']['path'], chain['metadata_vnode']['path']}
    original_maps = set() if chain is None else {chain['crypt']['path'], chain['linear']['path']}
    detached_names = {Path(path).name for path in original_maps}
    paths = [claim['source_parent'], target, claim['image'], *sorted(original_maps | original_vnodes)]
    if chain is not None:
        metadata = chain['metadata_vnode']['source']
        if os.path.lexists(metadata):
            raise ValueError('DragonFly original private LUKS1 metadata file remains in the registry')
        paths.append(metadata)
        if chain['mount']['filesystem'] == 'fuse':
            label = chain['mount']['source']
            if os.path.lexists(label):
                raise ValueError('DragonFly original encrypted FUSE label remains live')
            original_maps.add(label)
            paths.append(label)
    if dragonfly_owned_sessions(claim):
        raise ValueError('DragonFly original fixture still has a product session')

    def verify_mounts_and_maps():
        mounts = parse_mounts(dragonfly_storage_read(query, ['/sbin/mount', '-p']))
        for row in mounts:
            mounted = mount_unescape(row['target'])
            source = mount_unescape(row['source']).removesuffix('@DATA')
            if mounted == target or mounted.startswith(target + '/') or source in original_maps:
                raise ValueError('DragonFly original fixture still has a live mount')
        mapper_names = dragonfly_mapper_names(dragonfly_storage_read(query, ['/sbin/dmsetup', 'ls']))
        if detached_names & mapper_names or any(os.path.lexists(path) for path in original_maps):
            raise ValueError('DragonFly original device-mapper nodes remain live')

    def verify_vnodes():
        nodes = {str(entry) for entry in Path('/dev').iterdir()
                 if re.fullmatch(r'vn(?:0|[1-9][0-9]{0,7})', entry.name)}
        disks = parse_disks(dragonfly_storage_read(query, ['/sbin/sysctl', '-n', 'kern.disks']))
        if len(nodes) > 4096 or not {'/dev/' + name for name in disks if re.fullmatch(r'vn[0-9]+', name)} <= nodes:
            raise ValueError('DragonFly vnode inventory omits a native kernel unit')
        for path in sorted(nodes):
            _, _, packet = read_dragonfly_vnode(path)
            _, description, device, inode = struct.unpack('@i1024s4xI4xQ', packet)
            if not description[0]:
                continue
            if path in original_vnodes:
                raise ValueError('DragonFly original vnode remains active')
            if (not description.startswith(b'swap\0') and original_source is not None
                    and (device, inode) == (original_source['device'], original_source['inode'])):
                raise ValueError('DragonFly vnode still holds the original file')
        return nodes

    verify_mounts_and_maps()
    nodes = verify_vnodes()
    for path in ('/bin/ps', '/usr/bin/fstat'):
        root_path(path)
    references = active_references(paths, query, product_wide=False)
    if references['processes'] or dragonfly_owned_sessions(claim):
        raise ValueError('DragonFly processes or the native registry still reference the closed fixture')
    verify_mounts_and_maps()
    if verify_vnodes() != nodes:
        raise ValueError('DragonFly vnode nodes changed during release observation')
    return {'kernel_vnodes': 0, 'kernel_mappers': 0, 'process_references': 0,
            'vnode_units_examined': sorted(nodes), 'observed_processes': references['observed_processes']}
