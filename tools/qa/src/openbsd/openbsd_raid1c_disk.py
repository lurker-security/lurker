"""Verify an assigned physical RAID1C pair and its persistent descriptor."""

import hashlib
import inspect
import os
from pathlib import Path
import re
import stat

from lurker_lab.suites.bundles import load_json
from lurker_lab.common.mount_paths import open_mount_directory
from .openbsd_assigned_disk import OPENBSD_SD, inspect_openbsd_whole_disk, openbsd_disk_node, openbsd_disk_query
from .openbsd_crypto_devices import node_identity, raw_node
from .openbsd_crypto_disk import (OPENBSD_CRYPTO_DISK_FILESYSTEMS, administrator_openbsd_crypto_disk_source,
                                  observe_physical_disk_filesystem)
from lurker_lab.common.openbsd_guard import guard_owner, root_path
from .openbsd_mount import observe_openbsd_mount
from .openbsd_raid1c_observer import raid1c_status
from .openbsd_softraid_profile import decode_softraid_profile


RAID1C_DESCRIPTOR_DIR = '/var/db/lurker/raid1c'


def inspect_openbsd_raid1c_pair(assignments, *, idle):
    if not isinstance(assignments, list) or len(assignments) != 2:
        raise ValueError('OpenBSD physical RAID1C requires two assigned whole disks')
    disks = [inspect_openbsd_whole_disk(assignment, idle=idle) for assignment in assignments]
    if (disks[0]['disk'] == disks[1]['disk'] or disks[0]['serial'] == disks[1]['serial']
            or disks[0]['block_node'][4] == disks[1]['block_node'][4]):
        raise ValueError('OpenBSD physical RAID1C requires two distinct assigned disks')
    return disks


def physical_raid1c_disk(output, members):
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if (not rows or rows[0] != ['Volume', 'Status', 'Size', 'Device'] or len(members) != 2
            or len(set(members)) != 2 or not all(re.fullmatch(OPENBSD_SD, member) for member in members)):
        raise ValueError('OpenBSD RAID1C controller inventory or assigned member pair is invalid')
    expected = [f'<{member}a>' for member in members]
    matches = []
    for row, first, second in zip(rows[1:], rows[2:], rows[3:]):
        if len(row) != 6 or row[0] != 'softraid0' or row[5] != 'RAID1C' or [first[-1], second[-1]] != expected:
            continue
        if row[4] in members:
            raise ValueError('OpenBSD RAID1C reports a member as its own mapped disk')
        packet = '\n'.join(' '.join(line) for line in (rows[0], row, first, second))
        matches.append(raid1c_status(packet, row[4], member_type='sd'))
    if len(matches) != 1:
        raise ValueError('OpenBSD must map exactly one healthy RAID1C array from both assigned disks')
    return matches[0]


def raid1c_descriptor_inventory():
    directory = Path(RAID1C_DESCRIPTOR_DIR)
    if not os.path.lexists(directory):
        return []
    entries = sorted(entry.name for entry in root_path(directory, True).iterdir())
    if len(entries) > 512 or any(len(name) > 80 or not name.isascii() or not name.isprintable() for name in entries):
        raise ValueError('OpenBSD physical RAID1C descriptor inventory exceeds its bound')
    return entries


def physical_raid1c_descriptor(parent, assigned):
    profiles = []
    for member in assigned:
        with raw_node('r' + member['disk'] + 'a') as (descriptor, node):
            if os.minor(node.st_rdev) != (os.minor(member['raw_node'][4]) & ~15):
                raise ValueError('OpenBSD RAID1C partition does not belong to its assigned whole disk')
            packet = os.pread(descriptor, 4096, 8192)
            if os.pread(descriptor, 4096, 8192) != packet:
                raise ValueError('OpenBSD physical RAID1C header changed during its read')
        profiles.append(decode_softraid_profile(packet, 'raid1c'))
    uuid = profiles[0]['volume_uuid']
    if [item['member_index'] for item in profiles] != [0, 1] or profiles[1]['volume_uuid'] != uuid:
        raise ValueError('OpenBSD physical RAID1C headers do not identify the assigned member order')
    name = uuid + '.raid1c.json'
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    try:
        info = os.fstat(descriptor)
        if (info.st_uid, info.st_mode, info.st_nlink) != (0, stat.S_IFREG | 0o600, 1) or not 0 < info.st_size < 4096:
            raise ValueError('OpenBSD RAID1C descriptor must be a protected regular file')
        data = os.read(descriptor, 4096)
        if (len(data) != info.st_size or data != os.pread(descriptor, 4096, 0)
                or node_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != node_identity(info)):
            raise ValueError('OpenBSD RAID1C descriptor changed during observation')
    finally:
        os.close(descriptor)
    expected = {'version': 2, 'volume_type': 'raid1c', 'array_uuid': uuid,
                'member_paths': [disk['source'] for disk in assigned],
                'physical': [{'rdev': disk['block_node'][4], 'bytes': disk['bytes'], 'metadata_id': disk['duid']}
                             for disk in assigned]}
    if load_json(data) != expected:
        raise ValueError('OpenBSD physical RAID1C descriptor does not bind both assigned disks')
    return {'name': name, 'identity': list(node_identity(info)), 'sha256': hashlib.sha256(data).hexdigest(),
            'profiles': profiles}


def observe_openbsd_physical_raid1c(request, filesystem):
    common = {'schema', 'lock', 'assignments', 'action'}
    extra = {'idle': set(), 'mounted': {'path'}, 'descriptor': {'baseline'}, 'retire': {'baseline', 'record'}}
    if (filesystem not in OPENBSD_CRYPTO_DISK_FILESYSTEMS or not isinstance(request, dict)
            or type(request.get('schema')) is not int or request['schema'] != 1 or not isinstance(request.get('action'), str)
            or request['action'] not in extra or set(request) != common | extra[request['action']]):
        raise ValueError('OpenBSD physical RAID1C request is invalid')
    owner = guard_owner(request['lock'])
    action = request['action']
    assigned = inspect_openbsd_raid1c_pair(request['assignments'], idle=action != 'mounted')
    if action == 'idle':
        result = {'assigned': assigned, 'descriptors': raid1c_descriptor_inventory()}
    elif action == 'mounted':
        if not isinstance(request['path'], str) or re.fullmatch(r'/srv/build/lurker/workspace/test/lurker-v01-[a-z0-9_]{8}/mnt', request['path']) is None:
            raise ValueError('OpenBSD physical RAID1C requires its private V01 mountpoint')
        mount_request = {key: request[key] for key in ('schema', 'lock', 'path')}
        mount = observe_openbsd_mount(mount_request)
        members = [disk['disk'] for disk in assigned]
        array = physical_raid1c_disk(openbsd_disk_query(['/sbin/bioctl', '-i', 'softraid0']), members)
        facts = observe_physical_disk_filesystem(mount, filesystem, array, owner['uid'])
        detail = openbsd_disk_query(['/sbin/bioctl', '-i', array['disk']])
        if (any(member['bytes'] > disk['bytes'] for member, disk in zip(array['members'].values(), assigned, strict=True))
                or raid1c_status(detail, array['disk'], member_type='sd') != array
                or inspect_openbsd_raid1c_pair(request['assignments'], idle=False) != assigned
                or observe_openbsd_mount(mount_request) != mount
                or openbsd_disk_node('/dev/' + array['disk'] + 'a', raw=False) != facts['mapped_node']):
            raise ValueError('OpenBSD physical RAID1C mount or member identity changed during observation')
        result = {'assigned': assigned, 'mount': mount, 'array': array, **facts}
    else:
        baseline = request['baseline']
        if not isinstance(baseline, list) or len(baseline) > 512 or any(not isinstance(name, str) for name in baseline):
            raise ValueError('OpenBSD physical RAID1C requires its initial descriptor inventory')
        directory = root_path(RAID1C_DESCRIPTOR_DIR, True)
        parent = open_mount_directory(str(directory))
        try:
            record = physical_raid1c_descriptor(parent, assigned)
            name = record['name']
            if name in baseline or raid1c_descriptor_inventory() != sorted([*baseline, name]):
                raise ValueError('OpenBSD physical RAID1C descriptor is not the one new test artifact')
            if action == 'retire':
                if (request['record'] != record or inspect_openbsd_raid1c_pair(request['assignments'], idle=True) != assigned
                        or physical_raid1c_descriptor(parent, assigned) != record):
                    raise ValueError('OpenBSD physical RAID1C descriptor changed before retirement')
                guard_owner(owner)
                os.unlink(name, dir_fd=parent)
                os.fsync(parent)
                if raid1c_descriptor_inventory() != baseline:
                    raise ValueError('OpenBSD physical RAID1C descriptor inventory is not restored')
            result = {'assigned': assigned, 'descriptor': record}
        finally:
            os.close(parent)
    guard_owner(owner)
    return result


def administrator_openbsd_raid1c_disk_source(filesystem):
    source = administrator_openbsd_crypto_disk_source(filesystem).rsplit('\ntry:\n', 1)[0]
    source += f'\nimport hashlib\nRAID1C_DESCRIPTOR_DIR={RAID1C_DESCRIPTOR_DIR!r}\n'
    functions = (raid1c_status, inspect_openbsd_raid1c_pair, physical_raid1c_disk, raid1c_descriptor_inventory,
                 decode_softraid_profile, physical_raid1c_descriptor, observe_openbsd_physical_raid1c)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + f'''
try:
 raw=sys.stdin.buffer.read(65537)
 if len(raw)>65536:raise ValueError('OpenBSD physical RAID1C request exceeds its bound')
 print(json.dumps(observe_openbsd_physical_raid1c(load_json(raw),{filesystem!r}),sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
 print(json.dumps({{'state':'refused','problem':str(error)}},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
