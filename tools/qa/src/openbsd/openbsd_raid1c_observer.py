"""Bind the original RAID1C members to the mounted OpenBSD device."""

import inspect
import os
from pathlib import Path
import re
import stat
import subprocess

from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.common.layout import qa_directory
from lurker_lab.common.mount_paths import open_mount_directory
from .openbsd_crypto_chain import writable_mount_flags
from .openbsd_crypto_devices import (FFS1_OFFSET, FFS2_OFFSET, SUPERBLOCK_SIZE, ffs1_identity, ffs2_identity,
                                     node_identity, raw_ffs1_identity, raw_ffs2_identity, raw_node, vnode_backing_identity)
from .openbsd_exchange_filesystem import (OPENBSD_EXCHANGE_TOOLS, openbsd_exchange_extent, openbsd_exchange_filesystem,
                                         openbsd_exchange_writer)
from lurker_lab.common.openbsd_guard import root_path
from .openbsd_mount import administrator_mount_source, is_openbsd_reboot_mountpoint, observe_openbsd_mount


def raid1c_status(output, disk, *, degraded=False, member_type='vnd'):
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if (len(rows) != 4 or rows[0] != ['Volume', 'Status', 'Size', 'Device']
            or re.fullmatch(r'sd(?:0|[1-9][0-9]{0,4})', disk) is None):
        raise ValueError('Native bioctl did not report one RAID1C volume with two members')
    volume, *members = rows[1:]
    status = 'Degraded' if degraded else 'Online'
    if (len(volume) != 6 or volume[0] != 'softraid0' or not volume[1].isdigit()
            or volume[2] != status or volume[4:] != [disk, 'RAID1C']
            or re.fullmatch(r'[1-9][0-9]{0,19}', volume[3]) is None):
        raise ValueError('Native bioctl did not report the original RAID1C volume status')
    if degraded:
        # softraid assigns slot zero to the surviving vnode in either direction.
        # Bind that slot to the original file identity when observing the chain.
        if members.pop() != ['1', 'Offline', 'key', 'disk', '0:1.0', 'noencl', '<>']:
            raise ValueError('Native RAID1C degradation requires an offline member without a vnode')
    if member_type not in {'vnd', 'sd'}:
        raise ValueError('Native RAID1C member type is unknown')
    volume_bytes = int(volume[3])
    result = {}
    for index, row in enumerate(members):
        if (len(row) != 6 or row[:2] != [str(index), 'Online']
                or re.fullmatch(r'[1-9][0-9]{0,19}', row[2]) is None or not volume_bytes <= int(row[2])):
            raise ValueError('Native bioctl did not report both online and sized RAID1C members')
        slot = re.fullmatch(rf'<({member_type}(?:0|[1-9][0-9]{{0,4}}))a>', row[-1])
        if slot is None or slot[1] in (member['unit'] for member in result.values()):
            raise ValueError('Native RAID1C members need distinct partitions of the assigned type')
        result[str(index)] = {'unit': slot[1], 'bytes': int(row[2])}
    return {'disk': disk, 'volume_bytes': volume_bytes, 'members': result}


def raid1c_exchange_disk(output, members):
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if not rows or rows[0] != ['Volume', 'Status', 'Size', 'Device']:
        raise ValueError('Native bioctl did not report the RAID1C controller inventory')
    disks = []
    for row, first, second in zip(rows[1:], rows[2:], rows[3:]):
        if len(row) != 6 or row[0] != 'softraid0' or row[2] != 'Online' or row[5] != 'RAID1C':
            continue
        packet = '\n'.join(' '.join(line) for line in (rows[0], row, first, second))
        chain = raid1c_status(packet, row[4])
        observed = {slot: vnode_backing_identity(member['unit']) for slot, member in chain['members'].items()}
        if all((vnode['source_device'], vnode['source_inode'])
               == (members[slot]['source']['device'], members[slot]['source']['inode']) for slot, vnode in observed.items()):
            disks.append(chain['disk'])
    if len(disks) != 1:
        raise ValueError('OpenBSD cannot bind one RAID1C disk to both original FUSE members')
    return disks[0]


def raid1c_member_path(value, operation):
    """Check the private case path against the operation in the host lock."""
    file = Path(value)
    if (not file.is_absolute() or str(file) != value or '..' in file.parts or len(file.parts) < 9
            or file.name not in {'image', 'peer'} or file.parent.name != 'mirror' or file.parents[1].name != 'payload'
            or re.fullmatch('[0-9a-f]{64}', file.parents[2].name) is None or file.parents[3].name != 'cases'
            or file.parents[4] != qa_directory({'test_root': file.parents[6]}, operation)):
        raise ValueError('RAID1C requires a member in the assigned case directory')
    return file


def observe_raid1c(request, *, filesystem='ufs2', allow_confirmed_reboot=False):
    exchange = filesystem in OPENBSD_EXCHANGE_TOOLS
    if (filesystem not in {'ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS} or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'path', 'members'}):
        raise ValueError('RAID1C observation requires an exact native fixture')
    members = request['members']
    path = request['path']
    owner = request['lock']
    scope = re.fullmatch(r'/srv/build/lurker/workspace/test/lurker-(o0[12]|v0[14569])-[a-z0-9_]{8}/mnt', path) if isinstance(path, str) else None
    case_id = scope[1] if scope is not None else None
    if case_id is None and isinstance(owner, dict) and is_openbsd_reboot_mountpoint(path, owner.get('uid')):
        case_id = 'v10'
    if (case_id is None or (filesystem != 'ufs2' and case_id != 'v01')
            or (allow_confirmed_reboot and case_id != 'v10') or not isinstance(members, dict)):
        raise ValueError('RAID1C observation requires its private test mount and member pair')
    degraded = case_id == 'o02' and len(members) == 1
    if (degraded and set(members) not in ({'0'}, {'1'})) or (not degraded and set(members) != {'0', '1'}):
        raise ValueError('RAID1C observation requires its original member identities')
    mount_request = {key: request[key] for key in ('schema', 'lock', 'path')}
    guard_options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
    mount = observe_openbsd_mount(mount_request, **guard_options)
    if (mount['filesystem'] != ('fuse' if exchange else 'ffs') or mount['readonly'] is not False
            or mount['root']['uid'] != owner['uid']):
        raise ValueError('RAID1C requires the original writable login-user mount')

    def native(argv):
        root_path(argv[0])
        packet = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True)
        if packet.stderr or len(packet.stdout) > 65536:
            raise ValueError('RAID1C native control output is unavailable')
        return packet.stdout.decode('utf-8', 'strict')

    if exchange:
        if mount['source'] != 'fusefs':
            raise ValueError('RAID1C exchange mount lacks its native FUSE source')
        disk = raid1c_exchange_disk(native(['/sbin/bioctl', '-i', 'softraid0']), members)
    else:
        source = re.fullmatch(r'/dev/(sd(?:0|[1-9][0-9]{0,4}))a', mount['source'])
        if source is None:
            raise ValueError('RAID1C FFS mount lacks its native softraid partition')
        disk = source[1]
    provider = '/dev/' + disk + 'a'
    block = os.lstat(provider)
    if (not stat.S_ISBLK(block.st_mode) or block.st_uid != 0 or block.st_mode & 0o022
            or not exchange and block.st_rdev != mount['root']['device']):
        raise ValueError('RAID1C mount differs from its native block provider')

    def native_chain():
        chain = raid1c_status(native(['/sbin/bioctl', '-i', disk]), disk, degraded=degraded)
        natives = {}
        for index, member in zip(sorted(members), chain['members'].values(), strict=True):
            record = members[index]
            if set(record) != {'path', 'source'} or not isinstance(record['path'], str):
                raise ValueError('RAID1C member claim differs from the original fixture')
            original = record['source']
            file = raid1c_member_path(record['path'], owner['operation'])
            if (original['uid'] != owner['uid'] or original['mode'] != 0o100600
                    or original['links'] not in {1, 2} or original['bytes'] != 536870912):
                raise ValueError('RAID1C requires the owned regular-file pair')
            directory = open_mount_directory(str(file.parent))
            try:
                if storage_source_record(os.stat(file.name, dir_fd=directory, follow_symlinks=False)) != original:
                    raise ValueError('RAID1C member identity changed')
                node = vnode_backing_identity(member['unit'])
            finally:
                os.close(directory)
            if (member['bytes'] > original['bytes']
                    or (node['source_device'], node['source_inode']) != (original['device'], original['inode'])):
                raise ValueError('RAID1C vnode differs from its original member')
            natives[index] = node
        if len({(item['source_device'], item['source_inode']) for item in natives.values()}) != len(members):
            raise ValueError('RAID1C native members must each have an original identity')
        return chain | {'vnodes': natives, **({'degraded': True} if degraded else {})}

    chain = native_chain()
    details = {}
    if exchange:
        details = openbsd_exchange_filesystem(filesystem, provider, path, owner['uid'], mount['root']['gid'],
                                              chain['volume_bytes'], native)
        facts = details.pop('filesystem')
    else:
        read_superblock = raw_ffs1_identity if filesystem == 'ufs1' else raw_ffs2_identity
        facts = read_superblock(disk, block.st_rdev)
    if (not 0 < facts['filesystem_bytes'] <= chain['volume_bytes']
            or observe_openbsd_mount(mount_request, **guard_options) != mount or native_chain() != chain
            or node_identity(os.lstat(provider)) != node_identity(block)):
        raise ValueError('RAID1C native volume, filesystem or members changed during observation')
    if not exchange and case_id in {'v01', 'v10'}:
        mount['flags'] = writable_mount_flags(mount, native)
    return {'mount': mount, 'filesystem': facts, 'array': chain} | ({'exchange': details} if exchange else {})


def administrator_raid1c_observer_source(filesystem='ufs2', *, allow_confirmed_reboot=False):
    if filesystem not in {'ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS}:
        raise ValueError('RAID1C observer requires an assigned native filesystem')
    mount_source = administrator_mount_source(allow_confirmed_reboot=allow_confirmed_reboot)
    source = mount_source.rsplit('\ntry:\n', 1)[0] + '\n'
    source += ('from contextlib import contextmanager\nfrom pathlib import Path\n'
               'import os,platform,re,stat,struct,subprocess,fcntl\n'
               f'FFS1_OFFSET={FFS1_OFFSET}\nFFS2_OFFSET={FFS2_OFFSET}\nSUPERBLOCK_SIZE={SUPERBLOCK_SIZE}\nFILESYSTEM={filesystem!r}\n'
               f'OPENBSD_EXCHANGE_TOOLS={OPENBSD_EXCHANGE_TOOLS!r}\n'
               'VND_QUERY=struct.Struct("@1024siIQ")\nVNDIOCGET=0xc0000000 | (VND_QUERY.size << 16) | (ord("F") << 8) | 3\n')
    functions = (storage_source_record, node_identity, raw_node, vnode_backing_identity, ffs1_identity, ffs2_identity,
                 raw_ffs1_identity, raw_ffs2_identity, decode_exfat_boot_sector, decode_ntfs_boot_sector,
                 openbsd_exchange_extent, openbsd_exchange_filesystem, openbsd_exchange_writer,
                 parse_native_mounts, writable_mount_flags, raid1c_status, raid1c_exchange_disk,
                 qa_directory, raid1c_member_path, observe_raid1c)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('RAID1C observation request exceeds its bound')
 print(json.dumps(observe_raid1c(load_json(raw),filesystem=FILESYSTEM,allow_confirmed_reboot=ALLOW_CONFIRMED_REBOOT),sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
 raise SystemExit(1)
'''
    return source
