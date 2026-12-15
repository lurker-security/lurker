"""Read and guard the exact DragonFly device under the active suite lock."""

import hashlib
import inspect
import os
from pathlib import Path
import re
import stat

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from .dragonfly_mapper_identity import dragonfly_mapper_dependencies, parse_dragonfly_mapper_dependencies
from .dragonfly_partition import (DISK_UNIT_MASK, HAMMER2_GPT_TYPE, SECTOR_BYTES, dragonfly_assigned_partition,
                                  dragonfly_device_node, dragonfly_disk_geometry, dragonfly_disk_output,
                                  dragonfly_disk_unit, dragonfly_gpt_partition, dragonfly_partition_identity)
from lurker_lab.suites.freebsd.freebsd_state import parse_mounts
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, guard_owner, root_path
from lurker_lab.suites.storage.storage_source_digest import VERACRYPT_HEADER_REGION


def dragonfly_open_device(output, disk_unit):
    lines = output.splitlines()
    if not lines or lines[0].split() != ['USER', 'CMD', 'PID', 'FD', 'DEV', 'INUM', 'MODE', 'SZ|DV', 'R/W']:
        raise ValueError('DragonFly native descriptor listing is unavailable')
    for line in lines[1:]:
        mode = re.search(r'(?<!\S)02[0-7]{4}(?!\S)', line)
        if mode is None:
            continue
        device = re.fullmatch(r'\s+([0-9]{1,3}),([0-9]{1,10}) *:-?[0-9]+ +[rw]+\s*', line[mode.end():])
        if device is None:
            raise ValueError('DragonFly native descriptor has an unknown device number')
        major, minor = map(int, device.groups())
        if (major, minor & DISK_UNIT_MASK) == disk_unit:
            return True
    return False


def dragonfly_partition_use(partition, *, mapper=None, mounted_at=None, metadata_device=None):
    if mounted_at is not None and (mapper is not None or not Path(mounted_at).is_absolute()):
        raise ValueError('the assigned DragonFly disk requires one exact native consumer')
    if metadata_device is not None and (type(metadata_device) is not int or not 0 < metadata_device <= 0xffffffff
            or not isinstance(mapper, str) or re.fullmatch(r'lurker_linear_[0-9]+_[0-9]+_[0-9]+', mapper) is None):
        raise ValueError('the assigned DragonFly disk requires its identified LUKS1 linear mapper')
    expected_unit = dragonfly_disk_unit(partition['disk_node']['rdev'])

    def refers_to_disk(source):
        name = mount_unescape(source).split('@', maxsplit=1)[0]
        candidate = Path('/dev', name)
        if not candidate.is_relative_to('/dev'):
            return False
        try:
            node = candidate.stat()
        except FileNotFoundError:
            if name.startswith('/dev/'):
                raise ValueError('DragonFly native consumer names a missing device') from None
            return False
        return stat.S_ISCHR(node.st_mode) and dragonfly_disk_unit(node.st_rdev) == expected_unit

    mounts = parse_mounts(dragonfly_disk_output('/sbin/mount', '-p'))
    if mounted_at is not None:
        owned = [row for row in mounts if mount_unescape(row['target']) == mounted_at]
        if (len(owned) != 1 or mount_unescape(owned[0]['source']) != partition['source'] + '@DATA'
                or owned[0]['type'] != 'hammer2' or set(owned[0]['flags']) & {'ro', 'rw'} != {'rw'}):
            raise ValueError('the assigned DragonFly disk requires its original writable HAMMER2 DATA mount')
        mounts = [row for row in mounts if row is not owned[0]]
    swaps = dragonfly_disk_output('/usr/sbin/swapinfo', '-k').splitlines()
    if not swaps or swaps[0].split() != ['Device', '1K-blocks', 'Used', 'Avail', 'Capacity', 'Type']:
        raise ValueError('DragonFly native swap inventory is unavailable')
    paths = [source for row in mounts
             for source in (row['source'].split(':') if row['type'] == 'hammer2' else [row['source']])]
    for row in swaps[1:]:
        fields = row.split()
        if not fields or fields[0] == 'Total':
            continue
        if len(fields) != 6 or not fields[0].startswith('/dev/'):
            raise ValueError('DragonFly swap inventory contains an unknown provider')
        paths.append(fields[0])
    paths.append(dragonfly_disk_output('/sbin/sysctl', '-n', 'kern.dumpdev').strip())
    if any(refers_to_disk(source) for source in paths if source):
        raise ValueError('the assigned DragonFly disk is mounted or used for swap or dump')

    matched = None
    listing = dragonfly_disk_output('/sbin/dmsetup', 'ls').strip()
    if listing != 'No devices found':
        if not listing:
            raise ValueError('DragonFly native mapper inventory is empty')
        seen = set()
        for row in listing.splitlines():
            match = re.fullmatch(r'([A-Za-z0-9][A-Za-z0-9_.+-]{0,127})\s+\([0-9]{1,3},\s*[0-9]{1,10}\)', row)
            if match is None or match[1] in seen:
                raise ValueError('DragonFly mapper inventory contains an ambiguous row')
            name = match[1]
            seen.add(name)
            dependencies = dragonfly_disk_output('/sbin/dmsetup', 'deps', name)
            pairs = parse_dragonfly_mapper_dependencies(dependencies)
            if any(major in (0, expected_unit[0]) and minor & DISK_UNIT_MASK == expected_unit[1] for major, minor in pairs):
                if name != mapper or matched is not None:
                    raise ValueError('an unrelated provider consumes the assigned DragonFly disk')
                source = partition['node']['rdev']
                dependencies_expected = (source,) if metadata_device is None else (source, metadata_device)
                matched = dragonfly_mapper_dependencies(dependencies, dependencies_expected)
    if mapper is not None:
        if metadata_device is not None:
            if matched is None:
                raise ValueError('the original DragonFly LUKS1 linear mapper lost its assigned partition')
            return {'name': mapper, 'devices': matched}
        sectors = (partition['length_bytes'] - 2 * VERACRYPT_HEADER_REGION) // SECTOR_BYTES
        if matched is None or dragonfly_disk_output('/sbin/dmsetup', 'status', mapper).split() != ['0', str(sectors), 'crypt']:
            raise ValueError('the original DragonFly VeraCrypt mapper does not use the assigned device extent')
        return {'name': mapper, 'device': matched[0], 'sectors': sectors}
    if dragonfly_open_device(dragonfly_disk_output('/usr/bin/fstat', '-n'), expected_unit):
        raise ValueError('the assigned DragonFly disk has an open descriptor')
    return None


def dragonfly_partition_header_digests(partition):
    source, node = partition['source'], partition['node']
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        def matches():
            info = os.fstat(descriptor)
            return (stat.S_ISCHR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                    and {'device': info.st_dev, 'inode': info.st_ino, 'rdev': info.st_rdev} == node
                    and dragonfly_device_node(source) == node)

        if not matches():
            raise ValueError('the DragonFly partition changed before header verification')
        length = VERACRYPT_HEADER_REGION
        offsets = {'primary': 0, 'backup': partition['length_bytes'] - length}
        parts = {name: os.pread(descriptor, length, offset) for name, offset in offsets.items()}
        if any(len(part) != length or not any(part) for part in parts.values()) or not matches():
            raise ValueError('the DragonFly partition lacks both VeraCrypt header regions')
        return {name: hashlib.sha256(part).hexdigest() for name, part in parts.items()}
    finally:
        os.close(descriptor)


def observe_dragonfly_partition(request):
    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'assignment', 'partition', 'mapper', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in {'admit', 'idle', 'headers', 'mapped'}
            or (request['partition'] is None) != (request['action'] == 'admit')
            or (request['mapper'] is None) != (request['action'] != 'mapped')
            or request['mapper'] is not None and (not isinstance(request['mapper'], str)
                    or re.fullmatch(r'lurker_vc_[0-9]{1,24}_[0-9]{1,24}_[0-9]{1,24}', request['mapper']) is None)):
        raise ValueError('invalid DragonFly partition observation request')
    owner = guard_owner(request['lock'])
    partition = dragonfly_assigned_partition(request['assignment'])
    if request['partition'] is not None and request['partition'] != partition:
        raise ValueError('the DragonFly observation differs from the original case partition')
    mapper = dragonfly_partition_use(partition, mapper=request['mapper'])
    digests = dragonfly_partition_header_digests(partition) if request['action'] == 'headers' else None
    if dragonfly_assigned_partition(request['assignment']) != partition:
        raise ValueError('the DragonFly disk changed during its native observation')
    guard_owner(owner)
    return {'partition': partition, 'mapper': mapper, 'header_digests': digests}


def administrator_dragonfly_partition_source():
    constants = ('DISK_UNIT_MASK', 'HAMMER2_GPT_TYPE', 'SECTOR_BYTES', 'VERACRYPT_HEADER_REGION')
    source = 'import hashlib,json,os,platform,re,stat,subprocess,sys\nfrom pathlib import Path\nfrom uuid import UUID\n'
    source += ''.join(f'{name}={globals()[name]!r}\n' for name in constants)
    functions = (unique_object, reject_constant, load_json, root_path, boot_fields, boot_matches, guard_owner,
                 dragonfly_disk_geometry, dragonfly_gpt_partition, dragonfly_device_node, dragonfly_disk_unit,
                 dragonfly_disk_output, dragonfly_partition_identity, dragonfly_assigned_partition, mount_unescape, parse_mounts,
                 parse_dragonfly_mapper_dependencies, dragonfly_mapper_dependencies, dragonfly_open_device,
                 dragonfly_partition_use, dragonfly_partition_header_digests, observe_dragonfly_partition)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly partition request exceeds its bound')
 print(json.dumps(observe_dragonfly_partition(load_json(raw)),sort_keys=True,allow_nan=False),flush=True)
except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
 print(json.dumps({'state':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
