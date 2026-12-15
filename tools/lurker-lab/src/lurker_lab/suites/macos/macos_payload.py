"""Run the fixed file and SQLite workloads on an identified native Mac mount."""

import json
import os
from pathlib import Path
import platform
import stat
import sys

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from .macos_state import disk_identity, uuid_identity
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mount_probe import NativeMountProbe
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_namespace import run_namespace_phase
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, run_payload_phase
from lurker_lab.suites.storage.mounted_sqlite import run_mounted_sqlite
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs


class MacImageMountProbe:
    def __init__(self, mountpoint, volume, uuid):
        self.mountpoint = mountpoint
        self.device = '/dev/' + disk_identity(volume)
        self.uuid = uuid_identity(uuid)

    def same_mount(self, descriptor, current):
        native = os.stat(self.device, follow_symlinks=False)
        if (not stat.S_ISBLK(native.st_mode) or os.fstat(descriptor).st_dev != native.st_rdev
                or current['root']['device'] != native.st_rdev):
            raise ValueError('payload descriptor differs from the admitted Mac block device')

    def identity(self, path, descriptor):
        if path != self.mountpoint:
            raise ValueError('payload mountpoint changed after Mac APFS admission')
        info = os.fstat(descriptor)
        current = {'schema': 1, 'system': 'Darwin', 'filesystem': 'apfs', 'mountpoint': path,
                   'volume_uuid': self.uuid, 'source': self.device, 'root': mount_root_metadata(info),
                   'readonly': bool(os.fstatvfs(descriptor).f_flag & os.ST_RDONLY)}
        self.same_mount(descriptor, current)
        named = open_mount_directory(path)
        try:
            if mount_root_metadata(os.fstat(named)) != current['root']:
                raise ValueError('Mac mount path differs from its held descriptor')
        finally:
            os.close(named)
        return current


def run_phase(request):
    required = {'schema', 'phase', 'journal', 'inputs', 'mount'}
    sqlite_fields = (required - {'inputs'}) | {'expected_profile'}
    if (platform.system() != 'Darwin' or os.getuid() != os.geteuid() or os.getuid() <= 0
            or not isinstance(request, dict) or set(request) not in (required, required | {'compiled'}, sqlite_fields)
            or type(request['schema']) is not int or request['schema'] != 1
            or request['phase'] not in {'write', 'append', 'verify', 'namespace'}):
        raise ValueError('Mac payload phase requires the assigned login user and fixed input schema')
    sqlite = 'expected_profile' in request
    if sqlite and (request['phase'] == 'namespace'
                   or (request['expected_profile'] is not None if request['phase'] == 'write'
                       else not isinstance(request['expected_profile'], dict))):
        raise ValueError('Mac SQLite workload requires the original profile identity on reopen')
    mount = request['mount']
    if (not isinstance(mount, dict) or mount.get('mountpoint') in (None, '/')
            or not Path(mount['mountpoint']).is_relative_to(Path(request['journal']).parent)
            or Path(request['journal']).is_relative_to(Path(mount['mountpoint']))):
        raise ValueError('Mac payload mount must belong to the private test work directory')
    source = None if sqlite else load_payload_inputs(request['inputs'])
    if 'compiled' in request:
        if (mount.get('system') != 'Darwin' or mount.get('filesystem') not in {'apfs', 'fuse-t', 'macfuse', 'exfat', 'msdos', 'ntfs', 'zfs'}
                or mount.get('readonly') is not False):
            raise ValueError('Mac payload requires a writable native mount identity')
        probe, expected = NativeMountProbe(request['compiled']), mount
    else:
        if set(mount) != {'mountpoint', 'volume', 'uuid'}:
            raise ValueError('Mac APFS payload requires the exact volume identity')
        probe = MacImageMountProbe(mount['mountpoint'], mount['volume'], mount['uuid'])
        descriptor = open_mount_directory(mount['mountpoint'])
        try:
            expected = probe.identity(mount['mountpoint'], descriptor)
        finally:
            os.close(descriptor)
    with MountGuard(mount['mountpoint'], expected, os.getuid(), probe=probe) as guard:
        if sqlite:
            return run_mounted_sqlite(guard, request['phase'], request['journal'], request['expected_profile'])
        if request['phase'] == 'namespace':
            return run_namespace_phase(guard, source, 'write', request['journal'])
        return run_payload_phase(guard, source, request['phase'], request['journal'])


def main():
    try:
        packet = sys.stdin.buffer.read(32769)
        if len(packet) > 32768:
            raise ValueError('Mac payload request exceeds its bounded schema')
        request = load_json(packet)
        receipt = run_phase(request)
    except PayloadFailure as error:
        receipt = error.receipt
    except (OSError, ValueError, TypeError, KeyError) as error:
        sys.stderr.write(json.dumps({'status': 'FAIL', 'error': str(error)}) + '\n')
        return 1
    sys.stdout.buffer.write(json_bytes(receipt))
    return 0 if receipt['status'] == 'PASS' else 1
