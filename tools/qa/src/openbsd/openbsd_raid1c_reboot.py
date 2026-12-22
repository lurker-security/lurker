"""Reopen the original OpenBSD RAID1C file pair after a normal guest reboot."""

import hashlib
from pathlib import Path
import secrets

from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bsd.bsd_vault_workload import verify_bsd_vault_payload
from lurker_lab.suites.bundles import regular_bytes
from lurker_lab.suites.freebsd.freebsd_reboot_case import RebootCasePending
from lurker_lab.suites.linux.linux_reboot_case import begin_storage_reboot_case
from lurker_lab.common.mount_paths import mount_root_metadata
from .openbsd_mount import is_openbsd_reboot_mountpoint
from .openbsd_raid1c_case import OpenBSDRaid1c
from .openbsd_raid1c_recipe import openbsd_raid1c_reboot_recipe
from .openbsd_storage import reboot_inventory_matches
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_inventory import capture_storage, reboot_sessions


def openbsd_raid1c_reboot_case(case, context):
    if case.recipe != openbsd_raid1c_reboot_recipe() or context['identity'].system != 'OpenBSD':
        raise ValueError('RAID1C reboot requires the frozen OpenBSD file pair')
    after_reboot = begin_storage_reboot_case(case, context)
    mirror = OpenBSDRaid1c(case, context['inputs'], context['identity'], context['state'], context['lock'],
                          after_reboot=after_reboot)
    if after_reboot:
        return verify_after_reboot(mirror, context['reboot_checkpoint'])
    return prepare_reboot(mirror, context['archive'])


def prepare_reboot(mirror, archive):
    case = mirror.case
    mirror.record_baseline()
    payloads = load_payload_inputs(str(prepare_storage_case_inputs(case, archive)))
    mirror.prepare_mountpoint()
    waiting = False
    try:
        mirror.prepare_storage_mount_observation()
        password = secrets.token_urlsafe(32).encode('ascii')
        profiles = mirror.create(password, filesystem=mirror.filesystem)
        snapshot, mount = mirror.open_storage_phase('write', password, None)
        verify_bsd_vault_payload(mirror, 'write', mount, payloads)
        mirror.close_storage_phase('write', snapshot, mount)
        filesystem = snapshot['filesystem']
        snapshot, mount = mirror.open_storage_phase('append', password, filesystem)
        verify_bsd_vault_payload(mirror, 'append', mount, payloads)
        case.check('append-volume-before-reboot', mirror.storage_mount_unchanged('append-before-reboot', snapshot, mount))
        atomic_bytes(case.work / 'reboot-credential', password)
        checkpoint = {'boot': mirror.identity.boot, 'inventory': mirror.baseline, 'sessions': mirror.original_sessions,
                      'mountpoint': mirror.mountpoint, 'underlay': mirror.underlay, 'filesystem': filesystem,
                      'sources': mirror.original, 'profiles': profiles, 'descriptor': mirror.descriptor_record,
                      'descriptor_sha256': hashlib.sha256(mirror.descriptor_bytes).hexdigest(),
                      'credential_sha256': hashlib.sha256(password).hexdigest()}
        waiting = True
        raise RebootCasePending(checkpoint)
    finally:
        if not waiting:
            mirror.record_cleanup()


def verify_after_reboot(mirror, checkpoint):
    case = mirror.case
    case.cleanup = 'retained'
    path = checkpoint['mountpoint']
    if not is_openbsd_reboot_mountpoint(path, mirror.identity.uid):
        raise ValueError('RAID1C checkpoint requires the original private reboot mountpoint')
    mirror.target, mirror.underlay = Path(path), checkpoint['underlay']
    mirror.original = checkpoint['sources']
    mirror.descriptor_record = checkpoint['descriptor']
    mirror.descriptor_bytes = bounded_regular_file(mirror.descriptor, 4096)
    _, mirror.baseline = capture_storage(case, mirror.inputs, mirror.identity, mirror.environment, 'reboot-storage-before')
    mirror.original_sessions = reboot_sessions(case, mirror.identity, mirror.sessions)
    mirror.prepare_storage_mount_observation()
    secret_path = case.work / 'reboot-credential'
    password = regular_bytes(case.work, secret_path.name)
    profiles = checkpoint['profiles']
    case.check('original-reboot-resources-released',
               checkpoint['boot'] != mirror.identity.boot
               and reboot_inventory_matches(checkpoint['inventory'], mirror.baseline)
               and checkpoint['sessions'] == mirror.original_sessions
               and not mirror.probe.mount_present(path) and mount_root_metadata(mirror.target.lstat()) == mirror.underlay
               and not any(mirror.target.iterdir())
               and set(mirror.original) == set(profiles) == {'image', 'peer'}
               and hashlib.sha256(mirror.descriptor_bytes).hexdigest() == checkpoint['descriptor_sha256']
               and mirror.profiles() == profiles
               and hashlib.sha256(password).hexdigest() == checkpoint['credential_sha256'])
    mirror.identify_members(profiles)
    try:
        payloads = load_payload_inputs(str(case.work / 'storage-inputs'))
        snapshot, mount = mirror.open_storage_phase('verify', password, checkpoint['filesystem'])
        verify_bsd_vault_payload(mirror, 'verify', mount, payloads)
        mirror.close_storage_phase('verify', snapshot, mount)
        mirror.verify_storage_source(profiles)
    finally:
        clean = mirror.record_cleanup()
        if clean:
            secret_path.unlink()
    case.check('cleanup-complete', clean)
