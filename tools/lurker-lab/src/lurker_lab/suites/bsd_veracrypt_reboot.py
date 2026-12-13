"""Reopen a native BSD VeraCrypt file after one assigned guest reboot."""

import hashlib
import os
from pathlib import Path
import re
import secrets
import tempfile
import xml.etree.ElementTree as ET

from lurker_lab.common.records import atomic_bytes
from lurker_lab.environment.dragonfly_mapper import LOAD as LOAD_DRAGONFLY_MAPPER
from .bsd_file_lifecycle import bsd_file_reboot_recipe
from .bsd_vault_workload import verify_bsd_vault_payload
from .bsd_veracrypt_keyfile import admit_bsd_veracrypt_case
from .bsd_veracrypt_lifecycle import BSDVeraCryptLifecycle, bsd_veracrypt_lifecycle_recipe
from .bundles import regular_bytes
from .freebsd_reboot_case import RebootCasePending
from .linux_reboot_case import begin_storage_reboot_case
from .mount_paths import mount_root_metadata
from .openbsd_guard import administrator_python as openbsd_python
from .openbsd_mount import create_openbsd_reboot_mountpoint, is_openbsd_reboot_mountpoint
from .openbsd_storage import reboot_inventory_matches as openbsd_inventory_matches
from .payload_inputs import load_payload_inputs
from .pkg_program import administrator_python
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'bsd-veracrypt-reboot'


def bsd_veracrypt_reboot_recipe(host):
    return bsd_file_reboot_recipe(bsd_veracrypt_lifecycle_recipe(host), OPERATION)


def geom_providers(inventory):
    # GEOM IDs are kernel addresses. Compare provider names and geometry across boots.
    root = ET.fromstring(inventory['geom']['xml'])
    return sorted((category.findtext('name'), provider.findtext('name'), provider.findtext('mediasize'),
                   provider.findtext('sectorsize')) for category in root.findall('class')
                  for provider in category.findall('geom/provider'))


def reboot_inventory_matches(system, before, after):
    if before.get('valid') is not True or after.get('valid') is not True:
        return False
    if system == 'FreeBSD':
        return before['mounts'] == after['mounts'] and geom_providers(before) == geom_providers(after)
    if system == 'OpenBSD':
        return openbsd_inventory_matches(before, after)
    if system != 'DragonFly':
        raise ValueError('Unexpected BSD reboot inventory')
    return all(before[name] == after[name] for name in ('mounts', 'disks', 'vnodes', 'mapper'))


def confirmed_round_handoff(owner, identity, history):
    """Recognize a host already advanced by a verified reboot in this round."""
    return (len(history) > 1 and len(history) == len(set(history))
            and owner.get('boot') == history[0] and identity.boot == history[-1])


def bsd_veracrypt_reboot_case(case, context):
    inputs, identity, state, owner = (context[name] for name in ('inputs', 'identity', 'state', 'lock'))
    expected = bsd_veracrypt_reboot_recipe(identity.host_id)
    handoff = confirmed_round_handoff(owner, identity, context.get('confirmed_boot_history', ()))
    admit_bsd_veracrypt_case(case, identity, owner, expected, confirmed_handoff=handoff)
    after_reboot = begin_storage_reboot_case(case, context)
    try:
        admin = openbsd_python() if identity.system == 'OpenBSD' else administrator_python()
    except (OSError, ValueError):
        if after_reboot:
            case.check('reboot-installed-artifact-match', False)
        case.block('setup', {'capability': 'native-administrator-python'})
    lifecycle = BSDVeraCryptLifecycle(case, inputs, identity, state, owner, after_reboot=after_reboot)
    lifecycle.confirmed_handoff = handoff
    lifecycle.admin, lifecycle.package = admin, state
    if after_reboot and identity.system == 'DragonFly':
        result = case.operation('reboot-enable-dragonfly-mapper',
                                [identity.sudo, '-n', '--', '/bin/sh', '-c', LOAD_DRAGONFLY_MAPPER,
                                 'lurker-lab-dragonfly-mapper'], case.work, lifecycle.environment, timeout_seconds=60)
        if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
            case.check('original-reboot-resources-released', False)
    if after_reboot:
        return verify_after_reboot(lifecycle, context['reboot_checkpoint'])
    return prepare_reboot(lifecycle, context['archive'])


def prepare_reboot(lifecycle, archive):
    case = lifecycle.case
    lifecycle.before = lifecycle.inventory('storage-before')
    if lifecycle.before.get('valid') is not True and not case.retained:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('native-inventory-readable', lifecycle.before.get('valid') is True)
    lifecycle.baseline = lifecycle.sessions('sessions-before')
    case.check('session-baseline-readable', True)
    payloads = load_payload_inputs(str(prepare_storage_case_inputs(case, archive)))
    if lifecycle.identity.system == 'OpenBSD':
        point = create_openbsd_reboot_mountpoint(lifecycle.identity.uid)
    else:
        parent = Path(tempfile.mkdtemp(prefix='lurker-v10-', dir='/var/tmp'))
        point = parent / 'mnt'
        point.mkdir(mode=0o700)
    lifecycle.mountpoint = str(point)
    lifecycle.leaf = mount_root_metadata(point.lstat())
    case.cleanup = 'unknown'
    waiting = False
    try:
        lifecycle.prepare_mount_observation()
        secret = secrets.token_urlsafe(24).encode('ascii')
        headers = lifecycle.create_vault(secret)
        mount, filesystem = lifecycle.open_phase('write', secret, None)
        verify_bsd_vault_payload(lifecycle, 'write', mount, payloads)
        lifecycle.close_phase('write', mount)
        mount, filesystem = lifecycle.open_phase('append', secret, filesystem)
        verify_bsd_vault_payload(lifecycle, 'append', mount, payloads)
        case.check('append-volume-before-reboot', lifecycle.observe('append-before-reboot') == lifecycle.volume
                   and lifecycle.probe.read_mount(lifecycle.mountpoint) == mount)
        atomic_bytes(case.work / 'reboot-credential', secret)
        checkpoint = {'inventory': lifecycle.before, 'sessions': lifecycle.baseline, 'mountpoint': str(point),
                      'leaf': lifecycle.leaf, 'source': lifecycle.original, 'filesystem': filesystem,
                      'headers': headers, 'credential_sha256': hashlib.sha256(secret).hexdigest()}
        waiting = True
        raise RebootCasePending(checkpoint)
    finally:
        if not waiting:
            lifecycle.record_cleanup()


def verify_after_reboot(lifecycle, checkpoint):
    case = lifecycle.case
    case.cleanup = 'retained'
    point = Path(checkpoint['mountpoint'])
    if lifecycle.identity.system == 'OpenBSD':
        valid_mountpoint = is_openbsd_reboot_mountpoint(checkpoint['mountpoint'], lifecycle.identity.uid)
    else:
        valid_mountpoint = (re.fullmatch(r'/var/tmp/lurker-v10-[a-z0-9_]{8}/mnt', str(point)) is not None
                            and point == point.resolve(strict=True))
    if not valid_mountpoint:
        raise ValueError('The reboot checkpoint does not name the original VeraCrypt mountpoint')
    lifecycle.mountpoint, lifecycle.leaf = str(point), checkpoint['leaf']
    lifecycle.original = checkpoint['source']
    lifecycle.before = lifecycle.inventory('reboot-storage-before')
    lifecycle.baseline = lifecycle.sessions('reboot-sessions-before')
    lifecycle.prepare_mount_observation(after_reboot=True)
    secret_path = case.work / 'reboot-credential'
    secret = regular_bytes(case.work, secret_path.name)
    case.check('original-reboot-resources-released',
               reboot_inventory_matches(lifecycle.identity.system, checkpoint['inventory'], lifecycle.before)
               and lifecycle.baseline == checkpoint['sessions']
               and not lifecycle.probe.mount_present(str(point))
               and mount_root_metadata(point.lstat()) == lifecycle.leaf
               and lifecycle.source_record() == lifecycle.original
               and hashlib.sha256(secret).hexdigest() == checkpoint['credential_sha256'])
    try:
        payloads = load_payload_inputs(str(case.work / 'storage-inputs'))
        mount, _ = lifecycle.open_phase('verify', secret, checkpoint['filesystem'])
        verify_bsd_vault_payload(lifecycle, 'verify', mount, payloads)
        lifecycle.close_phase('verify', mount)
        lifecycle.verify_source(checkpoint['headers'])
    finally:
        clean = lifecycle.record_cleanup()
        if clean:
            secret_path.unlink(missing_ok=True)
    case.check('cleanup-complete', clean)
