"""Verify a live native CRYPTO mapping of an assigned OpenBSD disk."""

import inspect
import re

from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from .openbsd_assigned_disk import (OPENBSD_SD, administrator_openbsd_whole_disk_source, inspect_openbsd_whole_disk,
                                   openbsd_disk_node, openbsd_disk_query)
from .openbsd_crypto_chain import crypto_volume
from .openbsd_crypto_devices import (FFS1_OFFSET, FFS2_OFFSET, SUPERBLOCK_SIZE, ffs1_identity, ffs2_identity,
                                     raw_ffs1_identity, raw_ffs2_identity, raw_node)
from .openbsd_exchange_filesystem import (OPENBSD_EXCHANGE_TOOLS, openbsd_exchange_extent, openbsd_exchange_filesystem,
                                         openbsd_exchange_writer)
from .openbsd_mount import observe_openbsd_mount


OPENBSD_CRYPTO_DISK_FILESYSTEMS = ('ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS)


def observe_physical_disk_filesystem(mount, filesystem, chain, uid):
    exchange = filesystem in OPENBSD_EXCHANGE_TOOLS
    provider = '/dev/' + chain['disk'] + 'a'
    node = openbsd_disk_node(provider, raw=False)
    if (mount['source'] != ('fusefs' if exchange else provider) or mount['filesystem'] != ('fuse' if exchange else 'ffs')
            or mount['readonly'] is not False or mount['root']['uid'] != uid
            or not exchange and mount['root']['device'] != node[4]):
        raise ValueError('OpenBSD mount does not match the original writable physical softraid mapping')
    facts = {}
    if exchange:
        facts = openbsd_exchange_filesystem(filesystem, provider, mount['mountpoint'], uid,
                                            mount['root']['gid'], chain['volume_bytes'], openbsd_disk_query)
        filesystem_facts = facts.pop('filesystem')
    else:
        read = raw_ffs1_identity if filesystem == 'ufs1' else raw_ffs2_identity
        filesystem_facts = read(chain['disk'], node[4])
    if not 0 < filesystem_facts['filesystem_bytes'] <= chain['volume_bytes']:
        raise ValueError('OpenBSD physical softraid filesystem exceeds its original mapped disk')
    return {'filesystem': filesystem_facts, 'exchange': facts, 'mapped_node': node}


def physical_crypto_disk(output, member):
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if (not rows or rows[0] != ['Volume', 'Status', 'Size', 'Device']
            or re.fullmatch(OPENBSD_SD, member) is None):
        raise ValueError('OpenBSD CRYPTO controller inventory or assigned member is missing')
    matches = []
    for row, chunk in zip(rows[1:], rows[2:]):
        if len(row) != 6 or row[0] != 'softraid0' or row[5] != 'CRYPTO' or chunk[-1] != f'<{member}a>':
            continue
        if re.fullmatch(OPENBSD_SD, row[4]) is None or row[4] == member:
            raise ValueError('OpenBSD CRYPTO reported an invalid mapped disk')
        packet = '\n'.join(' '.join(line) for line in (rows[0], row, chunk))
        matches.append(crypto_volume(packet, row[4], member_type='sd'))
    if len(matches) != 1:
        raise ValueError('OpenBSD must map exactly one CRYPTO disk from the assigned physical member')
    return matches[0]


def observe_openbsd_crypto_disk(request, filesystem):
    if (filesystem not in OPENBSD_CRYPTO_DISK_FILESYSTEMS or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'assignment', 'path'} or not isinstance(request['path'], str)
            or re.fullmatch(r'/srv/build/lurker/workspace/test/lurker-v01-[a-z0-9_]{8}/mnt', request['path']) is None):
        raise ValueError('OpenBSD physical CRYPTO observation requires its original V01 mount')
    mount_request = {key: request[key] for key in ('schema', 'lock', 'path')}
    mount = observe_openbsd_mount(mount_request)
    assigned = inspect_openbsd_whole_disk(request['assignment'], idle=False)
    def mapping():
        view = physical_crypto_disk(openbsd_disk_query(['/sbin/bioctl', '-i', 'softraid0']), assigned['disk'])
        detail = openbsd_disk_query(['/sbin/bioctl', '-i', view['disk']])
        if crypto_volume(detail, view['disk'], member_type='sd') != view:
            raise ValueError('OpenBSD controller and mapped disk disagree on the physical CRYPTO member')
        return view

    chain = mapping()
    facts = observe_physical_disk_filesystem(mount, filesystem, chain, request['lock']['uid'])
    if (not chain['volume_bytes'] <= chain['member_bytes'] <= assigned['bytes']
            or inspect_openbsd_whole_disk(request['assignment'], idle=False) != assigned or mapping() != chain
            or observe_openbsd_mount(mount_request) != mount
            or openbsd_disk_node('/dev/' + chain['disk'] + 'a', raw=False) != facts['mapped_node']):
        raise ValueError('OpenBSD physical CRYPTO identity changed during its mounted observation')
    return {'assigned': assigned, 'mount': mount, 'crypto': chain, **facts}


def administrator_openbsd_crypto_disk_source(filesystem):
    if filesystem not in OPENBSD_CRYPTO_DISK_FILESYSTEMS:
        raise ValueError('OpenBSD physical CRYPTO needs an assigned native filesystem')
    source = administrator_openbsd_whole_disk_source().rsplit('\ntry:\n', 1)[0]
    source += ('\nfrom contextlib import contextmanager\nimport platform,struct\n'
               f'FFS1_OFFSET={FFS1_OFFSET}\nFFS2_OFFSET={FFS2_OFFSET}\nSUPERBLOCK_SIZE={SUPERBLOCK_SIZE}\n'
               f'OPENBSD_EXCHANGE_TOOLS={OPENBSD_EXCHANGE_TOOLS!r}\n'
               f'OPENBSD_CRYPTO_DISK_FILESYSTEMS={OPENBSD_CRYPTO_DISK_FILESYSTEMS!r}\n')
    functions = (crypto_volume, raw_node, ffs1_identity, ffs2_identity, raw_ffs1_identity, raw_ffs2_identity,
                 decode_exfat_boot_sector, decode_ntfs_boot_sector, openbsd_exchange_extent, openbsd_exchange_writer,
                 openbsd_exchange_filesystem, observe_physical_disk_filesystem, physical_crypto_disk, observe_openbsd_crypto_disk)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + f'''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('OpenBSD physical CRYPTO observation exceeds its bound')
 print(json.dumps(observe_openbsd_crypto_disk(load_json(raw),{filesystem!r}),sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
 print(json.dumps({{'state':'refused','problem':str(error)}},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
