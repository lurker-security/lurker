"""Read the native filesystem identity of one mounted BSD VeraCrypt file."""

import inspect
import os
from pathlib import Path
import re
import stat
import uuid

from .bundles import load_json
from .dragonfly_mount import DRAGONFLY_VERACRYPT_PROVIDER
from .dragonfly_ufs1_identity import dragonfly_ufs1_identity
from .freebsd_ufs2_identity import freebsd_ufs2_identity
from .openbsd_crypto_devices import (FFS1_OFFSET, FFS2_OFFSET, SUPERBLOCK_SIZE, ffs1_identity, ffs2_identity, node_identity,
                                     raw_ffs1_identity, raw_ffs2_identity, raw_node)
from .openbsd_guard import administrator_python
from .openbsd_mount import administrator_mount_source, observe_openbsd_mount
from .storage_source_digest import VERACRYPT_HEADER_REGION


def observe_openbsd_veracrypt(request, *, filesystem='ufs2'):
    if (filesystem not in ('ufs1', 'ufs2') or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'path', 'source'}
            or not isinstance(request['source'], str)
            or re.fullmatch(r'/dev/vnd(?:0|[1-9][0-9]{0,4})a', request['source']) is None):
        raise ValueError('The FFS observation requires its assigned native provider')
    mount_request = {key: request[key] for key in ('schema', 'lock', 'path')}
    mount = observe_openbsd_mount(mount_request)
    node = os.lstat(request['source'])
    if (mount['source'] != request['source'] or mount['filesystem'] != 'ffs' or mount['readonly'] is not False
            or not stat.S_ISBLK(node.st_mode) or node.st_uid != 0 or mount['root']['device'] != node.st_rdev):
        raise ValueError('The original OpenBSD mount differs from its writable FFS provider')
    unit = request['source'].removeprefix('/dev/').removesuffix('a')
    read_superblock = raw_ffs1_identity if filesystem == 'ufs1' else raw_ffs2_identity
    superblock = read_superblock(unit, node.st_rdev, provider='vnd')
    if observe_openbsd_mount(mount_request) != mount:
        raise ValueError('The original OpenBSD mount changed during its FFS observation')
    return superblock


def administrator_openbsd_veracrypt_source(filesystem='ufs2'):
    if filesystem not in ('ufs1', 'ufs2'):
        raise ValueError('OpenBSD VeraCrypt requires its assigned native filesystem')
    source = administrator_mount_source().rsplit('\ntry:\n', 1)[0]
    source += f'\nfrom contextlib import contextmanager\nimport os,platform,re,stat,struct\nFFS2_OFFSET={FFS2_OFFSET}\n'
    source += f'FFS1_OFFSET={FFS1_OFFSET}\nSUPERBLOCK_SIZE={SUPERBLOCK_SIZE}\nOPENBSD_FILESYSTEM={filesystem!r}\n'
    functions = (node_identity, raw_node, ffs1_identity, ffs2_identity, raw_ffs1_identity, raw_ffs2_identity,
                 observe_openbsd_veracrypt)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('FFS observation request exceeds its bound')
 print(json.dumps(observe_openbsd_veracrypt(load_json(raw),filesystem=OPENBSD_FILESYSTEM),sort_keys=True,allow_nan=False),flush=True)
except (OSError, ValueError, KeyError, TypeError):
 raise SystemExit(1)
'''
    return source


def native_veracrypt_filesystem(lifecycle, label, volume, *, filesystem=None):
    from lurker_lab.common.records import json_bytes
    system = lifecycle.identity.system
    if filesystem is not None and (filesystem != 'ufs1' or system not in ('FreeBSD', 'OpenBSD', 'DragonFly')):
        raise ValueError('VeraCrypt filesystem observation requires its assigned native route')
    if system == 'FreeBSD':
        result = lifecycle.native(label, [*lifecycle.sudo, '/sbin/dumpfs', '-s', volume['source']])
        record = freebsd_ufs2_identity(result.decode('utf-8', 'strict'), 536608768, veracrypt=True,
                                      filesystem=filesystem or 'ufs2')
        return {'filesystem': record['filesystem'], 'id': record['filesystem_id']}
    if system == 'OpenBSD':
        version = filesystem or 'ufs2'
        request = {'schema': 1, 'lock': lifecycle.owner, 'path': volume['mountpoint'], 'source': volume['source']}
        argv = [*lifecycle.sudo, administrator_python(), '-I', '-S', '-B', '-c', administrator_openbsd_veracrypt_source(version)]
        facts = load_json(lifecycle.native(label, argv, control_input=json_bytes(request)))
        if (facts.get('filesystem') != version or facts.get('superblock_offset') != (FFS1_OFFSET if version == 'ufs1' else FFS2_OFFSET)
                or re.fullmatch(r'[a-f0-9]{8}:[a-f0-9]{8}', facts.get('id', '')) is None):
            raise ValueError('Native FFS observation omitted the original filesystem identity')
        return {'filesystem': version, 'id': facts['id']}
    if system == 'DragonFly':
        if filesystem == 'ufs1':
            provider = volume['source']
            if volume['filesystem'] != 'ufs' or re.fullmatch(DRAGONFLY_VERACRYPT_PROVIDER, provider) is None:
                raise ValueError('DragonFly UFS1 requires its original VeraCrypt mapper')
            source_bytes = lifecycle.original.get('length_bytes', lifecycle.image_bytes)
            payload_bytes = source_bytes - 2 * VERACRYPT_HEADER_REGION
            status = lifecycle.native(label + '-mapper', [*lifecycle.sudo, '/sbin/dmsetup', 'status', Path(provider).name])
            if payload_bytes % 512 or status.split() != [b'0', str(payload_bytes // 512).encode('ascii'), b'crypt']:
                raise ValueError('DragonFly UFS1 mapper extent differs from the original VeraCrypt source')
            result = lifecycle.native(label, [*lifecycle.sudo, '/sbin/dumpfs', provider])
            return dragonfly_ufs1_identity(result.decode('utf-8', 'strict'), payload_bytes)
        result = lifecycle.native(label, [*lifecycle.sudo, '/sbin/hammer2', '-s', volume['mountpoint'], 'pfs-fsid', 'DATA'])
        identifier = result.decode('ascii', 'strict').strip()
        parsed = uuid.UUID(identifier)
        if str(parsed) != identifier or parsed.int == 0:
            raise ValueError('Native HAMMER2 DATA filesystem lacks a persistent identity')
        return {'filesystem': 'hammer2', 'id': identifier}
    raise ValueError('Filesystem observation requires the assigned BSD')
