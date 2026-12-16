"""Check namespace or mode persistence on one identified local FSKit mount."""

import os
from pathlib import Path
import stat
import sys

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.storage.mount_probe import NativeMountProbe
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_namespace import protected_payload_snapshot, run_namespace_phase
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, run_payload_phase
from lurker_lab.suites.storage.payload_files import PayloadDirectory
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs


APPLEDOUBLE_PREFIX = bytes.fromhex('0005160700020000')
SIDECAR = '._page.txt'


def page_sidecar(guard):
    with PayloadDirectory(guard) as directory:
        data, record = directory.read(SIDECAR)
    if not len(APPLEDOUBLE_PREFIX) <= len(data) <= 1024 * 1024 or not data.startswith(APPLEDOUBLE_PREFIX):
        raise ValueError('gocryptfs page companion is not a bounded AppleDouble v2 file')
    return {'name': SIDECAR, 'bytes': len(data), 'sha256': record['sha256']}


def chmod_directory(guard, prepare):
    guard.check(writable=prepare)
    if prepare:
        os.mkdir('chmod-directory', 0o700, dir_fd=guard.descriptor)
    descriptor = os.open('chmod-directory', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=guard.descriptor)
    try:
        before = guard.check_descriptor(descriptor, writable=prepare)
        if before['uid'] != os.getuid() or not stat.S_ISDIR(before['mode']):
            raise ValueError('CryFS chmod target is not the owned test directory')
        if prepare:
            if stat.S_IMODE(before['mode']) != 0o700:
                raise ValueError('CryFS did not create the requested private directory')
            os.fchmod(descriptor, 0o750)
            os.fsync(descriptor)
            os.fsync(guard.descriptor)
        after = guard.check_descriptor(descriptor, writable=prepare)
        if after['inode'] != before['inode'] or stat.S_IMODE(after['mode']) != 0o750 or os.listdir(descriptor):
            raise ValueError('CryFS did not preserve the requested owned directory mode')
        return {'mode': 0o750, 'uid': after['uid'], 'gid': after['gid']}
    finally:
        os.close(descriptor)


def examine(request):
    if (not isinstance(request, dict) or set(request) != {'backend', 'phase', 'compiled', 'mount', 'inputs', 'journal'}
            or request['backend'] not in {'cryfs', 'gocryptfs'} or request['phase'] not in {'write', 'reopen'}
            or os.getuid() <= 0 or os.geteuid() != os.getuid() or request['mount'].get('filesystem') != 'fuse-t'
            or request['mount'].get('readonly') is not False):
        raise ValueError('Mac directory payload requires the original local FSKit mount and fixed case paths')
    inputs = load_payload_inputs(request['inputs'])
    path = request['mount']['mountpoint']
    journal = Path(request['journal'])
    prepare = request['phase'] == 'write'
    if not Path(path).is_relative_to(journal.parent) or journal.is_relative_to(path):
        raise ValueError('Mac directory journal overlaps the approved native mount')
    probe = NativeMountProbe(request['compiled'])
    with MountGuard(path, request['mount'], os.getuid(), probe=probe) as guard:
        if prepare:
            run_payload_phase(guard, inputs, 'write', journal.with_name(journal.name + '-write-data'))
        details = {}
        if request['backend'] == 'gocryptfs':
            if prepare:
                namespace = run_namespace_phase(guard, inputs, 'write', journal.with_name(journal.name + '-namespace'))
                details['namespace_actions'] = [action['id'] for action in namespace['actions']]
            details['appledouble'] = page_sidecar(guard)
        else:
            details['permissions'] = chmod_directory(guard, prepare)
        payload = protected_payload_snapshot(guard, inputs, 'write')
        return {'status': 'PASS', 'phase': request['phase'], 'backend': request['backend'], 'mount': request['mount'],
                'files': {name: record['sha256'] for name, record in payload['files'].items()}, **details}


def main():
    try:
        packet = sys.stdin.buffer.read(32769)
        if len(packet) > 32768:
            raise ValueError('Mac directory payload request exceeds its fixed input bound')
        result = examine(load_json(packet))
    except PayloadFailure as error:
        result = error.receipt
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        result = {'status': 'FAIL', 'problem': str(error), 'error_type': type(error).__name__}
    sys.stdout.buffer.write(json_bytes(result))
    return 0 if result['status'] == 'PASS' else 1
