"""Identify an assigned idle NetBSD GPT data wedge without opening it for writes."""

import argparse
import grp
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
from uuid import UUID

from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from .netbsd_cgd_chain import CGD_DISKLABEL_MOUNTS, CGD_HAMMER2_MIN_BYTES, cgd_mount_names
from .netbsd_guard import root_path


DISK = r'wd(?:0|[1-9][0-9]{0,4})'
WEDGE = r'dk(?:0|[1-9][0-9]{0,4})'
MAX_BYTES = (1 << 63) - 1


def wedge_extent(listing, wedge):
    if re.fullmatch(WEDGE, wedge) is None:
        raise ValueError('invalid native NetBSD wedge name')
    match = re.fullmatch(
        rf'{wedge} at ({DISK}): [^\r\n]+\n{wedge}: ([0-9]{{1,19}}) blocks at ([0-9]{{1,19}}), type: ffs\n',
        listing,
    )
    if match is None:
        raise ValueError('the native device is not an FFS data wedge on an ATA disk')
    blocks, offset = int(match[2]), int(match[3])
    if min(blocks, offset) <= 0 or blocks + offset > MAX_BYTES:
        raise ValueError('the native wedge extent is invalid')
    return match[1], offset, blocks


def wedge_geometry(listing, wedge, blocks):
    match = re.fullmatch(rf'/dev/r{wedge}: ([0-9]{{1,19}}) bytes in ([0-9]{{1,19}}) blocks of ([0-9]{{1,5}}) bytes\n',
                         listing)
    if match is None:
        raise ValueError('the native wedge geometry is unavailable')
    size, count, sector = map(int, match.groups())
    if count != blocks or not 512 <= sector <= 65536 or sector & (sector - 1) or size != count * sector:
        raise ValueError('the wedge size does not match its native sector count')
    return size, sector


def ata_identity(listing):
    serials = re.findall(r'^Model: [^\r\n]+?, Rev: [^\r\n]*?, Serial #: ([ -~]{1,40})$', listing, re.MULTILINE)
    media = re.findall(r'^Capacity [^\r\n]+?, ([0-9]{1,19}) sectors, ([0-9]{1,5}) bytes/sector$', listing, re.MULTILINE)
    if len(serials) != 1 or len(media) != 1 or not serials[0].strip():
        raise ValueError('the ATA disk did not report a unique serial and geometry')
    sectors, sector = map(int, media[0])
    if sectors <= 0 or not 512 <= sector <= 65536 or sector & (sector - 1) or sectors * sector > MAX_BYTES:
        raise ValueError('the ATA disk geometry is invalid')
    return serials[0].strip(), 'sata' if '\nSerial ATA capabilities:\n' in listing else 'ata', sectors * sector, sector


def gpt_data_partition(listing, partition_uuid, offset, blocks, disk_sectors):
    header = re.findall(r'^\s*([0-9]+)\s+1\s+(Pri|Sec) GPT header - ([A-Fa-f0-9-]{36})$', listing, re.MULTILINE)
    if (len(header) != 2 or [row[:2] for row in header] != [('1', 'Pri'), (str(disk_sectors - 1), 'Sec')]
            or UUID(header[0][2]).int == 0 or UUID(header[0][2]) != UUID(header[1][2])):
        raise ValueError('the primary and secondary NetBSD GPT headers do not agree')
    rows = re.findall(r'^\s*([0-9]+)\s+([0-9]+)\s+([1-9][0-9]*)\s+GPT part - ([A-Fa-f0-9-]{36})$',
                      listing, re.MULTILINE)
    matches = [(int(start), int(length), int(index)) for start, length, index, value in rows
               if UUID(value) == partition_uuid]
    if len(matches) != 1 or matches[0][:2] != (offset, blocks) or not 1 < offset < offset + blocks < disk_sectors - 1:
        raise ValueError('the GPT UUID does not bind the original wedge extent')
    if (listing.count('GPT part -') != len(rows)
            or any(UUID(value) != partition_uuid and (int(index) == matches[0][2]
                   or int(start) < offset + blocks and offset < int(start) + int(length))
                   for start, length, index, value in rows)):
        raise ValueError('another GPT entry is ambiguous or overlaps the assigned wedge')
    return matches[0][2]


def native_output(program, *args):
    group = grp.getgrnam('kmem').gr_gid if program == '/usr/bin/fstat' else 0
    path = str(root_path(program, file_gid=group))
    result = subprocess.run([path, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
                            env={'LC_ALL': 'C', 'PATH': '/sbin:/bin:/usr/sbin:/usr/bin'})
    if result.returncode != 0 or result.stderr or len(result.stdout) > 1024**2:
        raise ValueError(f'NetBSD could not read {Path(program).name} inventory')
    return result.stdout.decode('ascii')


def node_identity(path, *, block=False):
    target = Path(path)
    info = target.lstat()
    kind = stat.S_ISBLK if block else stat.S_ISCHR
    if target.resolve(strict=True) != target or not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError('the assigned wedge requires canonical administrator device nodes')
    return {'device': info.st_dev, 'inode': info.st_ino, 'rdev': info.st_rdev}


def assigned_partition(assignment, *, mounted_on=None, filesystem='ufs2'):
    if platform.system() != 'NetBSD' or os.geteuid() != 0:
        raise ValueError('the assigned wedge check requires a native NetBSD administrator')
    if filesystem not in {'ufs1', 'ufs2', *CGD_DISKLABEL_MOUNTS}:
        raise ValueError('the assigned wedge requires its original planned filesystem')
    disklabel = filesystem in CGD_DISKLABEL_MOUNTS
    partition_uuid = UUID(assignment['partition_uuid'])
    if (partition_uuid.int == 0 or assignment['transport'] not in {'ata', 'sata'}
            or type(assignment['bytes']) is not int or not 0 < assignment['bytes'] <= MAX_BYTES
            or not isinstance(assignment['serial'], str) or re.fullmatch(r'[ -~]{1,40}', assignment['serial']) is None
            or not assignment['serial'].strip()):
        raise ValueError('provide the serial, size and GPT partition UUID of an assigned ATA or SATA disk')

    def read_topology():
        names = native_output('/sbin/sysctl', '-n', 'hw.disknames').split()
        if len(names) > 1024 or len(set(names)) != len(names) or not all(re.fullmatch('[a-z][a-z0-9]{0,15}', n) for n in names):
            raise ValueError('the native NetBSD disk inventory is invalid')
        return [name for name in names if re.fullmatch(DISK, name)], [name for name in names if re.fullmatch(WEDGE, name)]

    def snapshot():
        disks, wedges = read_topology()
        matches = []
        for disk in disks:
            identity = ata_identity(native_output('/sbin/atactl', '/dev/r' + disk + 'd', 'identify'))
            if identity[0] == assignment['serial']:
                matches.append((disk, identity))
        if len(matches) != 1:
            raise ValueError('the assigned serial does not identify one NetBSD ATA disk')
        [(disk, (serial, transport, disk_bytes, disk_sector))] = matches
        disk_path = '/dev/r' + disk + 'd'
        if (transport, disk_bytes) != (assignment['transport'], assignment['bytes']):
            raise ValueError('the selected ATA disk differs from its site assignment')
        gpt = native_output('/sbin/gpt', 'show', '-g', disk_path)
        siblings, selected = [], []
        for wedge in wedges:
            raw = '/dev/r' + wedge
            listing = native_output('/sbin/dkctl', raw, 'getwedgeinfo')
            if not listing.startswith(f'{wedge} at {disk}: '):
                continue
            siblings.append(wedge)
            try:
                _, offset, blocks = wedge_extent(listing, wedge)
                index = gpt_data_partition(gpt, partition_uuid, offset, blocks, disk_bytes // disk_sector)
            except ValueError:
                continue
            size, sector = wedge_geometry(native_output('/sbin/dkctl', raw, 'getgeometry'), wedge, blocks)
            if sector != disk_sector or size < 64 * 1024**2:
                raise ValueError('the assigned FFS data wedge lacks usable CGD geometry')
            if disklabel and (sector != 512 or blocks > 0xffffffff):
                raise ValueError('the CGD disklabel requires a bounded wedge with 512-byte sectors')
            if filesystem == 'hammer2' and size < CGD_HAMMER2_MIN_BYTES:
                raise ValueError('the assigned HAMMER2 wedge needs at least 1025 MiB')
            selected.append({'source': '/dev/' + wedge, 'raw': raw, 'partition_uuid': str(partition_uuid),
                             'index': index, 'offset_bytes': offset * sector, 'length_bytes': size, 'sector_bytes': sector})
        if len(selected) != 1:
            raise ValueError('the assigned GPT UUID does not identify one native FFS data wedge')
        result, = selected
        related = {disk, *siblings}
        related_paths = {'/dev/' + item for name in related for item in (name, 'r' + name)}
        related_paths.update('/dev/' + prefix + disk + suffix for prefix in ('', 'r') for suffix in 'abcdefghijklmnop')
        root = native_output('/sbin/sysctl', '-n', 'kern.root_device').strip()
        mounts = parse_native_mounts(native_output('/sbin/mount'), 'NetBSD')
        swaps = native_output('/sbin/swapctl', '-s')
        if swaps != 'no swap devices configured\n':
            swaps = native_output('/sbin/swapctl', '-l')
        mappings = native_output('/sbin/cgdconfig', '-lv').splitlines()
        active_mapping = None
        if mounted_on is not None:
            wedge = Path(result['source']).name
            matches = [(row, match[1]) for row in mappings
                       if (match := re.fullmatch(rf'(cgd(?:0|[1-9][0-9]{{0,4}})): {wedge} aes-xts[ \t]*', row))]
            if len(matches) != 1:
                raise ValueError('the original GPT wedge lacks its one native AES-XTS mapping')
            row, unit = matches[0]
            mappings.remove(row)
            mapped_path = '/dev/' + unit + ('a' if disklabel else 'd')
            provider_paths = {'/dev/' + unit + suffix for suffix in 'abcdefghijklmnop'}
            pools = [mount['source'] for mount in mounts if mount['target'] == mounted_on and mount['type'] == 'zfs']
            if filesystem == 'zfs' and len(pools) != 1:
                raise ValueError('the original CGD mapping has no one ZFS pool at the assigned target')
            expected_source, expected_type = cgd_mount_names(unit, filesystem, pools[0] if filesystem == 'zfs' else None)
            expected_mounts = [mount for mount in mounts if mount['target'] == mounted_on
                               or mount['target'].startswith(mounted_on + '/')
                               or mount['source'].partition('@')[0] in provider_paths
                               or (filesystem == 'zfs' and mount['source'] == expected_source)
                               or (mount['source'] == '/dev/puffs' and mount['type'].removeprefix('puffs|') in provider_paths)]
            if (len(expected_mounts) != 1 or expected_mounts[0]['target'] != mounted_on
                    or expected_mounts[0]['source'] != expected_source or expected_mounts[0]['type'] != expected_type
                    or 'read-only' in expected_mounts[0]['flags'] or (not disklabel and 'log' not in expected_mounts[0]['flags'])):
                label = filesystem.upper() if disklabel else 'WAPBL'
                raise ValueError(f'the original CGD mapping has no writable {label} mount at the assigned target')
            active_mapping = {'unit': unit, 'path': mapped_path, 'mount': expected_mounts[0]}
        mapped_sources = {field.rstrip(',').removeprefix('/dev/') for row in mappings for field in row.split()}
        if (not root or root in related or root in related_paths or sum(row['target'] == '/' for row in mounts) != 1
                or any(row['source'].partition('@')[0] in related_paths
                       or row['source'] == '/dev/puffs' and row['type'].removeprefix('puffs|') in related_paths
                       for row in mounts)
                or any(row.split() and row.split()[0] in related_paths for row in swaps.splitlines())
                or related & mapped_sources or any(path.removeprefix('/dev/') in mapped_sources for path in related_paths)):
            raise ValueError('the assigned disk or one of its wedges is active')
        nodes = [disk_path, *sorted('/dev/' + prefix + sibling for sibling in siblings for prefix in ('', 'r'))]
        references = native_output('/usr/bin/fstat', *nodes).splitlines()
        if len(references) != 1 or references[0].split()[:3] != ['USER', 'CMD', 'PID']:
            raise ValueError('a process still holds a device node on the assigned disk')
        observation = result | {'disk': disk_path, 'serial': serial, 'transport': transport, 'disk_bytes': disk_bytes,
                                'disk_node': node_identity(disk_path), 'source_node': node_identity(result['source'], block=True),
                                'raw_node': node_identity(result['raw'])}
        if active_mapping is not None:
            observation['mapping'] = active_mapping
        return observation

    original = snapshot()
    if snapshot() != original:
        raise ValueError('the assigned NetBSD wedge changed during native inspection')
    return original


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--serial', required=True)
    parser.add_argument('--bytes', required=True, type=int)
    parser.add_argument('--transport', required=True, choices=('ata', 'sata'))
    parser.add_argument('--partition-uuid', required=True)
    arguments = parser.parse_args(argv)
    try:
        result = assigned_partition(vars(arguments))
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(json.dumps({'status': 'blocked', 'reason': str(error)}))
        return 2
    print(json.dumps({'status': 'ready', 'partition': result}, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
