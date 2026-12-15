"""Run a fixed payload phase on an assigned writable native directory vault."""

import os
from pathlib import Path
import platform
import re
import sys

from lurker_lab.common.records import json_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import load_json
from .directory_preferences import directory_request_fields, directory_workload_guard, writable_fuse
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS, run_namespace_phase
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, payload_actions, run_payload_phase
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


def directory_payload_actions(phase):
    return NAMESPACE_ACTIONS if phase == 'namespace' else payload_actions(phase)


def directory_payload(request):
    system = platform.system()
    confirmed_reboot = (system in {'DragonFly', 'OpenBSD'} and isinstance(request, dict)
                        and request.get('phase') == 'verify' and request.get('confirmed_reboot') is True)
    if (system not in {'Linux', 'FreeBSD', 'DragonFly', 'NetBSD', 'OpenBSD'} or not 0 < os.getuid() == os.geteuid()
            or not isinstance(request, dict) or set(request) != directory_request_fields(system) | (
                {'confirmed_reboot'} if confirmed_reboot else set())
            or type(request['schema']) is not int or request['schema'] != 1
            or request['phase'] not in ('write', 'namespace', 'append', 'verify')):
        raise ValueError('directory payload requires its assigned native caller and action')
    work = Path(request['work'])
    if not work.is_absolute() or str(work) != request['work'] or work.resolve(strict=True) != work:
        raise ValueError('directory payload requires the canonical case directory')
    private_directory(work)
    phase, mount = request['phase'], request['mount']
    suffix = ''
    if system == 'Linux':
        target = str(work / 'payload/mount')
        if not isinstance(mount, dict) or mount.get('mountpoint') != target or not writable_fuse(mount):
            raise ValueError('directory payload requires the assigned writable FUSE mount')
        workload = MountGuard(target, mount, os.getuid())
    else:
        # Y07 can start on a boot confirmed by a preceding V10 case. Its
        # three engines share one work directory and need separate journals.
        if system == 'DragonFly' and isinstance(request['transaction'], str) and '-' in request['transaction']:
            token, _, engine = request['transaction'].partition('-')
            if re.fullmatch('[a-f0-9]{32}', token) is None or engine not in DIRECTORY_ENGINES or phase == 'namespace':
                raise ValueError('invalid DragonFly combined reboot payload')
            suffix = '-' + engine
        boot_options = {'allow_confirmed_reboot': True} if confirmed_reboot or suffix else {}
        workload = directory_workload_guard(request, system, **boot_options)
    journal = work / ('directory-payload-' + phase + suffix)
    with workload as guard:
        inputs = load_payload_inputs(str(work / 'storage-inputs'))
        try:
            receipt = (run_namespace_phase(guard, inputs, 'write', journal) if phase == 'namespace'
                       else run_payload_phase(guard, inputs, phase, journal))
        except PayloadFailure as error:
            receipt = error.receipt
    return {'schema': 1, 'pid': os.getpid(), 'uid': os.getuid(), 'gid': os.getgid(), 'receipt': receipt}


def main():
    try:
        raw = sys.stdin.buffer.read(32769)
        if len(raw) > 32768:
            raise ValueError('directory payload request exceeds its bound')
        observed = directory_payload(load_json(raw))
    except (OSError, ValueError, TypeError, KeyError) as error:
        sys.stdout.buffer.write(json_bytes({'schema': 1, 'error_type': type(error).__name__}))
        return 1
    sys.stdout.buffer.write(json_bytes(observed))
    return 0 if observed['receipt']['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
