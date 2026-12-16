"""Identify a disposable OpenBSD SCSI disk through its assigned serial and capacity."""

import inspect
import os
from pathlib import Path
import re
import stat
import subprocess

from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from .openbsd_crypto_devices import node_identity
from lurker_lab.common.openbsd_guard import guard_owner, root_path
from .openbsd_mount import administrator_mount_source
from .openbsd_storage import parse_disks


OPENBSD_SD = r'sd(?:0|[1-9][0-9]{0,4})'


def scsi_serial(packet):
    if len(packet) != 255 or packet[:2] != b'\0\x80':
        raise ValueError('OpenBSD SCSI disk did not report a unit serial page')
    size = int.from_bytes(packet[2:4], 'big')
    serial = packet[4:4 + size].decode('ascii', 'strict').strip()
    if not 0 < size <= 251 or re.fullmatch(r'[ -~]{1,251}', serial) is None or any(packet[4 + size:]):
        raise ValueError('OpenBSD SCSI disk did not report one bounded serial')
    return serial


def scsi_capacity(packet):
    if len(packet) not in {8, 32}:
        raise ValueError('OpenBSD SCSI capacity has an unexpected length')
    width = 4 if len(packet) == 8 else 8
    last = int.from_bytes(packet[:width], 'big')
    sector = int.from_bytes(packet[width:width + 4], 'big')
    size = (last + 1) * sector
    if last <= 0 or sector < 512 or sector > 65536 or sector & (sector - 1) or size >= 2**63:
        raise ValueError('OpenBSD SCSI disk capacity is outside the supported sector geometry')
    return size, sector


def openbsd_whole_disklabel(content, disk, size, sector):
    if not content.startswith(f'# /dev/r{disk}c:\n') or re.findall(r'^type: (.*)$', content, re.M) != ['SCSI']:
        raise ValueError('OpenBSD disklabel does not identify the assigned SCSI disk')
    names = re.findall(r'^duid:[ \t]*([a-f0-9]{16})[ \t]*$', content, re.M)
    sectors = str(size // sector)
    if (len(names) != 1 or re.findall(r'^bytes/sector:[ \t]*([0-9]+)[ \t]*$', content, re.M) != [str(sector)]
            or re.findall(r'^total sectors:[ \t]*([0-9]+)[ \t]*$', content, re.M) != [sectors]
            or re.findall(r'^ +c:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+(\S+)', content, re.M) != [(sectors, '0', 'unused')]):
        raise ValueError('OpenBSD disklabel does not describe the whole assigned device geometry')
    return names[0] if names[0] != '0' * 16 else None


def openbsd_disk_node(path, *, raw):
    path = Path(path)
    info = path.lstat()
    kind = stat.S_ISCHR if raw else stat.S_ISBLK
    if path.resolve(strict=True) != path or not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError('OpenBSD assigned disk device node is unsafe')
    return list(node_identity(info))


def openbsd_disk_query(argv, *, binary=False, optional=False):
    root_path(argv[0])
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                            env={'LC_ALL': 'C', 'PATH': '/sbin:/bin:/usr/sbin:/usr/bin'})
    if result.returncode or result.stderr or len(result.stdout) > 1024**2:
        if optional:
            return None
        raise ValueError('OpenBSD could not read assigned disk inventory')
    return result.stdout if binary else result.stdout.decode('ascii', 'strict')


def openbsd_whole_assignment(assignment):
    return (isinstance(assignment, dict) and set(assignment) == {'kind', 'serial', 'bytes', 'transport'}
            and assignment['kind'] == 'guest-disk' and assignment['transport'] == 'scsi'
            and type(assignment['bytes']) is int and 64 * 1024**2 <= assignment['bytes'] < 2**63
            and isinstance(assignment['serial'], str) and re.fullmatch(r'[ -~]{1,251}', assignment['serial']) is not None
            and assignment['serial'] == assignment['serial'].strip() and bool(assignment['serial']))


def inspect_openbsd_whole_disk(assignment, *, idle=True, query=openbsd_disk_query):
    if not openbsd_whole_assignment(assignment):
        raise ValueError('Provide a disposable OpenBSD whole disk with an exact SCSI serial and byte count')

    def snapshot():
        rows = parse_disks(query(['/sbin/sysctl', '-n', 'hw.disknames']))
        arrays = query(['/sbin/bioctl', '-i', 'softraid0'])
        virtual = set(re.findall(r'^softraid0[ \t]+\S+[ \t]+\S+[ \t]+\S+[ \t]+(sd[0-9]+)[ \t]+\S+', arrays, re.M))
        candidates = []
        for row in rows:
            disk = row['device']
            if re.fullmatch(OPENBSD_SD, disk) is None or disk in virtual:
                continue
            raw = '/dev/r' + disk + 'c'
            packet = query(['/sbin/scsi', '-f', raw, '-c', '12 01 80 00 ff 00', '-i', '255', '-'],
                           binary=True, optional=True)
            if packet is not None and scsi_serial(packet) == assignment['serial']:
                candidates.append(row)
        if len(candidates) != 1:
            raise ValueError('OpenBSD did not find one physical disk with the assigned SCSI serial')
        row, = candidates
        disk = row['device']
        source, raw = '/dev/' + disk + 'c', '/dev/r' + disk + 'c'
        block_node, raw_node = openbsd_disk_node(source, raw=False), openbsd_disk_node(raw, raw=True)
        if os.minor(block_node[4]) != os.minor(raw_node[4]):
            raise ValueError('OpenBSD raw and block nodes identify different disks')
        packet = query(['/sbin/scsi', '-f', raw, '-c', '25 00 00 00 00 00 00 00 00 00', '-i', '8', '-'], binary=True)
        if packet[:4] == b'\xff' * 4:
            packet = query(['/sbin/scsi', '-f', raw, '-c', '9e 10 00 00 00 00 00 00 00 00 00 00 00 20 00 00',
                            '-i', '32', '-'], binary=True)
        size, sector = scsi_capacity(packet)
        label = openbsd_whole_disklabel(query(['/sbin/disklabel', disk]), disk, size, sector)
        if size != assignment['bytes'] or label != row['duid']:
            raise ValueError('OpenBSD assigned capacity or disklabel identity differs from the kernel')
        if idle:
            def sibling(value):
                name = value.removeprefix('/dev/').removeprefix('r')
                return re.fullmatch(disk + r'[a-p]', name) is not None or (
                    label is not None and re.fullmatch(label + r'\.[a-p]', name) is not None)

            mounts = parse_native_mounts(query(['/sbin/mount']), 'OpenBSD')
            swap = query(['/sbin/swapctl', '-l']).splitlines()
            if (any(sibling(mount['source']) for mount in mounts)
                    or any(sibling(line.split()[0]) for line in swap if line.strip())
                    or any(sibling(name) for name in re.findall(r'<([^>]*)>', arrays))):
                raise ValueError('OpenBSD assigned disk has a mounted, swap, or softraid partition')
            nodes = [name for prefix in ('', 'r') for part in 'abcdefghijklmnop'
                     if os.path.lexists(name := '/dev/' + prefix + disk + part)]
            holders = query(['/usr/bin/fstat', *nodes]).splitlines()
            if (len(holders) != 1 or holders[0].split() !=
                    ['USER', 'CMD', 'PID', 'FD', 'MOUNT', 'INUM', 'MODE', 'R/W', 'SZ|DV', 'NAME']):
                raise ValueError('OpenBSD assigned disk has an open native holder or unknown descriptor state')
        return dict(assignment, disk=disk, source=source, raw=raw, duid=label, sector_bytes=sector,
                    block_node=block_node, raw_node=raw_node)

    original = snapshot()
    if snapshot() != original:
        raise ValueError('OpenBSD assigned disk changed during observation')
    return original


def observe_openbsd_whole_disk(request):
    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'assignment', 'idle'}
            or type(request['schema']) is not int or request['schema'] != 1 or type(request['idle']) is not bool):
        raise ValueError('OpenBSD whole-disk observation request is invalid')
    guard_owner(request['lock'])
    record = inspect_openbsd_whole_disk(request['assignment'], idle=request['idle'])
    guard_owner(request['lock'])
    return record


def administrator_openbsd_whole_disk_source():
    source = administrator_mount_source().rsplit('\ntry:\n', 1)[0]
    source += f'\nimport os,re,stat,subprocess\nfrom pathlib import Path\nOPENBSD_SD={OPENBSD_SD!r}\n'
    functions = (parse_disks, parse_native_mounts, node_identity, scsi_serial, scsi_capacity, openbsd_whole_disklabel,
                 openbsd_disk_node, openbsd_disk_query, openbsd_whole_assignment, inspect_openbsd_whole_disk,
                 observe_openbsd_whole_disk)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('OpenBSD disk observation request exceeds its bound')
 print(json.dumps(observe_openbsd_whole_disk(load_json(raw)),sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
 print(json.dumps({'state':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
