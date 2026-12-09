"""Run the shared five-file workload on an identified native Mac APFS mount."""

import json
import os
from pathlib import Path
import platform
import stat
import sys

from lurker_lab.common.records import json_bytes
from .bundles import load_json
from .macos_state import disk_identity, uuid_identity
from .mount_paths import mount_root_metadata, open_mount_directory
from .mounted_identity import MountGuard
from .mounted_payload import PayloadFailure, run_payload_phase
from .payload_inputs import load_payload_inputs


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
    if (platform.system() != 'Darwin' or os.getuid() != os.geteuid() or os.getuid() <= 0
            or not isinstance(request, dict) or set(request) != {'schema', 'phase', 'journal', 'inputs', 'mount'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['phase'] not in {'write', 'append', 'verify'}):
        raise ValueError('Mac payload phase requires the assigned login user and fixed input schema')
    mount = request['mount']
    if (not isinstance(mount, dict) or set(mount) != {'mountpoint', 'volume', 'uuid'}
            or mount['mountpoint'] == '/'
            or not Path(mount['mountpoint']).is_relative_to(Path(request['journal']).parent)):
        raise ValueError('Mac payload mount must belong to the private test work directory')
    probe = MacImageMountProbe(mount['mountpoint'], mount['volume'], mount['uuid'])
    source = load_payload_inputs(request['inputs'])
    descriptor = open_mount_directory(mount['mountpoint'])
    try:
        expected = probe.identity(mount['mountpoint'], descriptor)
    finally:
        os.close(descriptor)
    with MountGuard(mount['mountpoint'], expected, os.getuid(), probe=probe) as guard:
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
