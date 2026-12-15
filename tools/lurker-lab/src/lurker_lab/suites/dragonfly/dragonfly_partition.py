"""Identify one assigned DragonFly ATA disk and its GPT data partition."""

import os
from pathlib import Path
import platform
import re
import stat
import subprocess
from uuid import UUID

from lurker_lab.suites.packages.pkg_guard import root_path


HAMMER2_GPT_TYPE = '5cbb9ad1-862d-11dc-a94d-01301bb8a9f5'
SECTOR_BYTES = 512
DISK_UNIT_MASK = 0x01e000f8


def dragonfly_disk_geometry(output, path, *, partition=False):
    extended = r" fstype='[^'\r\n]+'(?: ofstype=[^\s]+)? storage_uuid='([0-9a-f-]{36})'" if partition else ''
    row = re.fullmatch(rf'{re.escape(path)} +blksize=512 +offset=0x([0-9a-f]{{12,16}}) size=0x([0-9a-f]{{12,16}})'
                       r' +[0-9]+\.[0-9]{2} [KMG]B' + extended + '\n', output)
    if row is None:
        raise ValueError('DragonFly diskinfo did not identify the assigned 512-byte geometry')
    offset, size = int(row[1], 16), int(row[2], 16)
    if offset % 512 or not 0 < size <= (1 << 63) - 1 or size % 512 or bool(offset) != partition:
        raise ValueError('DragonFly diskinfo reported an invalid disk extent')
    identity = str(UUID(row[3])) if partition else None
    return offset, size, identity


def dragonfly_gpt_partition(output, disk, sectors, identity):
    lines = output.splitlines()
    header = rf'Disk {re.escape(disk)}: [0-9.]+[KMGTP]B \({sectors} 512-byte sectors\)'
    if (len(lines) < 7 or re.fullmatch(header, lines[0]) is None
            or lines[1].split() != ['Start', 'Sectors', 'Size', 'Index', 'Contents']):
        raise ValueError('DragonFly GPT output does not identify the assigned disk and sector count')
    extents, partitions, headers = 0, [], []
    for line in lines[2:]:
        row = re.fullmatch(r'\s*([0-9]{1,19}) +([1-9][0-9]{0,18}) +\S+ +(-|[0-9]{1,3}) +([^\r\n]+)', line)
        if row is None or int(row[1]) != extents:
            raise ValueError('DragonFly GPT output has missing or overlapping sectors')
        start, length, index, contents = row.groups()
        extents += int(length)
        if index != '-':
            partitions.append((int(start), int(length), int(index), contents))
        elif contents in ('Primary GPT header', 'Secondary GPT header'):
            headers.append((int(start), int(length), contents))
        elif contents not in {'PMBR', 'Primary GPT table', 'Secondary GPT table', 'Unused'}:
            raise ValueError('the selected DragonFly disk has an unexpected layout')
    if (extents != sectors or headers != [(1, 1, 'Primary GPT header'), (sectors - 1, 1, 'Secondary GPT header')]
            or len(partitions) != 1):
        raise ValueError('the assigned DragonFly disk must contain both GPT headers and one data partition')
    offset, blocks, index, contents = partitions[0]
    if not 1 <= index <= 127 or contents != 'GPT part - ' + identity or not 1 < offset < offset + blocks < sectors - 1:
        raise ValueError('the assigned identity must describe a non-system DragonFly GPT data partition')
    return offset * 512, blocks * 512, index


def dragonfly_device_node(path):
    path = Path(path)
    root_path(path.parent, directory=True)
    info = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISCHR(info.st_mode) or info.st_uid != 0
            or info.st_mode & 0o022 or not 0 < info.st_rdev <= 0xffffffff):
        raise ValueError('the assigned DragonFly disk requires a canonical administrator character device')
    return {'device': info.st_dev, 'inode': info.st_ino, 'rdev': info.st_rdev}


def dragonfly_disk_unit(rdev):
    # DragonFly encodes the device major between two parts of the minor cookie.
    return (rdev >> 8) & 0xff, rdev & DISK_UNIT_MASK


def dragonfly_disk_output(path, *args):
    tool = root_path(path, single=path != '/usr/sbin/swapinfo')
    if path == '/usr/sbin/swapinfo':
        # The base system also installs swapinfo as pstat.
        links = tool.stat().st_nlink
        if links != 1 and (links != 2 or not tool.samefile(root_path('/usr/sbin/pstat'))):
            raise ValueError('DragonFly swapinfo has an unexpected executable link')
    command = str(tool)
    result = subprocess.run([command, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
                            env={'LC_ALL': 'C', 'PATH': '/sbin:/bin:/usr/sbin:/usr/bin'})
    if result.returncode != 0 or result.stderr or len(result.stdout) > 1024**2:
        raise ValueError(f'DragonFly could not read {Path(path).name} inventory')
    return result.stdout.decode('utf-8', 'strict')


def dragonfly_partition_identity(disk, size, partition_uuid):
    disk_node = dragonfly_device_node(disk)
    if dragonfly_disk_geometry(dragonfly_disk_output('/sbin/diskinfo', '-x', disk), disk) != (0, size, None):
        raise ValueError('the original DragonFly disk does not match its assigned size')
    offset, length, index = dragonfly_gpt_partition(dragonfly_disk_output('/sbin/gpt', 'show', '-g', disk),
                                                   disk, size // SECTOR_BYTES, str(partition_uuid))
    if dragonfly_gpt_partition(dragonfly_disk_output('/sbin/gpt', 'show', '-u', disk),
                               disk, size // SECTOR_BYTES, HAMMER2_GPT_TYPE) != (offset, length, index):
        raise ValueError('the DragonFly partition type and UUID describe different extents')
    source = f'{disk}s{index}'
    part_node = dragonfly_device_node(source)
    geometry = dragonfly_disk_geometry(dragonfly_disk_output('/sbin/diskinfo', '-x', source), source, partition=True)
    if (geometry != (offset, length, str(partition_uuid)) or length < 512 * 1024**2
            or part_node['rdev'] == disk_node['rdev']
            or dragonfly_disk_unit(part_node['rdev']) != dragonfly_disk_unit(disk_node['rdev'])):
        raise ValueError('the original partition UUID or extent differs from native DragonFly geometry')
    return {'disk': disk, 'disk_node': disk_node, 'disk_bytes': size,
            'source': source, 'node': part_node, 'partition_uuid': str(partition_uuid),
            'offset_bytes': offset, 'length_bytes': length, 'sector_bytes': SECTOR_BYTES}


def dragonfly_assigned_partition(assignment):
    if (platform.system() != 'DragonFly' or platform.machine() != 'x86_64' or os.geteuid() != 0
            or not isinstance(assignment, dict) or set(assignment) != {'kind', 'serial', 'bytes', 'transport', 'partition_uuid'}
            or assignment['kind'] != 'guest-disk' or assignment['transport'] != 'ata'
            or not isinstance(assignment['serial'], str)
            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}', assignment['serial']) is None
            or type(assignment['bytes']) is not int or not 0 < assignment['bytes'] <= (1 << 63) - 1
            or assignment['bytes'] % SECTOR_BYTES):
        raise ValueError('provide the serial, size and GPT UUID of one disposable DragonFly ATA guest disk')
    partition_uuid = UUID(assignment['partition_uuid'])
    if not partition_uuid.int:
        raise ValueError('the DragonFly partition UUID must be nonzero')

    def snapshot():
        alias = '/dev/serno/' + assignment['serial']
        serial_device = dragonfly_device_node(alias)['rdev']
        disks = dragonfly_disk_output('/sbin/sysctl', '-n', 'kern.disks').split()
        if len(disks) > 4096 or len(disks) != len(set(disks)):
            raise ValueError('the DragonFly disk inventory is ambiguous')
        candidates = ['/dev/' + name for name in disks if re.fullmatch(r'ad(?:0|[1-9][0-9]{0,4})', name)]
        [disk] = [name for name in candidates if dragonfly_device_node(name)['rdev'] == serial_device]
        return dragonfly_partition_identity(disk, assignment['bytes'], partition_uuid) | {'serial': assignment['serial']}

    receipt = snapshot()
    if snapshot() != receipt:
        raise ValueError('the assigned DragonFly disk changed during its read-only observation')
    return receipt
