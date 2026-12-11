"""Bind the original RAID1C members to the mounted OpenBSD FFS device."""

import inspect
import os
from pathlib import Path
import re
import stat
import subprocess

from .linux_loop_identity import storage_source_record
from .mount_paths import open_mount_directory
from .openbsd_crypto_devices import (FFS1_OFFSET, FFS2_OFFSET, SUPERBLOCK_SIZE, ffs1_identity, ffs2_identity,
                                     node_identity, raw_ffs1_identity, raw_ffs2_identity, raw_node, vnode_backing_identity)
from .openbsd_guard import root_path
from .openbsd_mount import administrator_mount_source, observe_openbsd_mount


def raid1c_status(output, disk, *, degraded=False):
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
    volume_bytes = int(volume[3])
    result = {}
    for index, row in enumerate(members):
        if (len(row) != 6 or row[:2] != [str(index), 'Online']
                or re.fullmatch(r'[1-9][0-9]{0,19}', row[2]) is None or not volume_bytes <= int(row[2])):
            raise ValueError('Native bioctl did not report both online and sized RAID1C members')
        slot = re.fullmatch(r'<(vnd(?:0|[1-9][0-9]{0,4}))a>', row[-1])
        if slot is None or slot[1] in (member['unit'] for member in result.values()):
            raise ValueError('Native RAID1C members need two distinct file-backed vnode partitions')
        result[str(index)] = {'unit': slot[1], 'bytes': int(row[2])}
    return {'disk': disk, 'volume_bytes': volume_bytes, 'members': result}


def observe_raid1c(request, *, filesystem='ufs2'):
    if (filesystem not in {'ufs1', 'ufs2'} or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'path', 'members'}):
        raise ValueError('RAID1C observation requires an exact native fixture')
    members = request['members']
    path = request['path']
    scope = re.fullmatch(r'/tmp/lurker-(o0[12]|v0[14569])-[a-z0-9_]{8}/mnt', path) if isinstance(path, str) else None
    if scope is None or (filesystem == 'ufs1' and scope[1] != 'v01') or not isinstance(members, dict):
        raise ValueError('RAID1C observation requires its private test mount and member pair')
    degraded = scope[1] == 'o02' and len(members) == 1
    if (degraded and set(members) not in ({'0'}, {'1'})) or (not degraded and set(members) != {'0', '1'}):
        raise ValueError('RAID1C observation requires its original member identities')
    mount_request = {key: request[key] for key in ('schema', 'lock', 'path')}
    owner = request['lock']
    mount = observe_openbsd_mount(mount_request)
    source = re.fullmatch(r'/dev/(sd(?:0|[1-9][0-9]{0,4}))a', mount['source'])
    if (source is None or mount['filesystem'] != 'ffs' or mount['readonly'] is not False
            or mount['root']['uid'] != owner['uid']):
        raise ValueError('RAID1C requires the original writable login-user FFS mount')
    disk = source[1]
    block = os.lstat(mount['source'])
    if (not stat.S_ISBLK(block.st_mode) or block.st_uid != 0 or block.st_mode & 0o022
            or block.st_rdev != mount['root']['device']):
        raise ValueError('RAID1C mount differs from its native block provider')
    bioctl = root_path('/sbin/bioctl')

    def native_chain():
        packet = subprocess.run([str(bioctl), '-i', disk], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=15, check=True)
        if packet.stderr or len(packet.stdout) > 65536:
            raise ValueError('RAID1C native control output is unavailable')
        chain = raid1c_status(packet.stdout.decode('ascii', 'strict'), disk, degraded=degraded)
        natives = {}
        for index, member in zip(sorted(members), chain['members'].values(), strict=True):
            record = members[index]
            if set(record) != {'path', 'source'} or not isinstance(record['path'], str):
                raise ValueError('RAID1C member claim differs from the original fixture')
            original = record['source']
            file = Path(record['path'])
            if (not file.is_absolute() or file.name not in {'image', 'peer'} or str(file) != record['path']
                    or len(file.parts) < 8 or file.parent.name != 'mirror' or file.parents[1].name != 'payload'
                    or re.fullmatch('[0-9a-f]{64}', file.parents[2].name) is None or file.parents[3].name != 'cases'
                    or file.parents[4].name != owner['operation'] or file.parents[5].name != 'qualification'
                    or original['uid'] != owner['uid'] or original['mode'] != 0o100600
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
    read_superblock = raw_ffs1_identity if filesystem == 'ufs1' else raw_ffs2_identity
    facts = read_superblock(disk, block.st_rdev)
    if (not 0 < facts['filesystem_bytes'] <= chain['volume_bytes']
            or observe_openbsd_mount(mount_request) != mount or native_chain() != chain
            or node_identity(os.lstat(mount['source'])) != node_identity(block)):
        raise ValueError('RAID1C native volume, filesystem or members changed during observation')
    return {'mount': mount, 'filesystem': facts, 'array': chain}


def administrator_raid1c_observer_source(filesystem='ufs2'):
    if filesystem not in {'ufs1', 'ufs2'}:
        raise ValueError('RAID1C observer requires an assigned native FFS version')
    source = administrator_mount_source().rsplit('\ntry:\n', 1)[0] + '\n'
    source += ('from contextlib import contextmanager\nfrom pathlib import Path\n'
               'import os,platform,re,stat,struct,subprocess,fcntl\n'
               f'FFS1_OFFSET={FFS1_OFFSET}\nFFS2_OFFSET={FFS2_OFFSET}\nSUPERBLOCK_SIZE={SUPERBLOCK_SIZE}\nFILESYSTEM={filesystem!r}\n'
               'VND_QUERY=struct.Struct("@1024siIQ")\nVNDIOCGET=0xc0000000 | (VND_QUERY.size << 16) | (ord("F") << 8) | 3\n')
    functions = (storage_source_record, node_identity, raw_node, vnode_backing_identity, ffs1_identity, ffs2_identity,
                 raw_ffs1_identity, raw_ffs2_identity,
                 raid1c_status, observe_raid1c)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('RAID1C observation request exceeds its bound')
 print(json.dumps(observe_raid1c(load_json(raw),filesystem=FILESYSTEM),sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
 raise SystemExit(1)
'''
    return source
