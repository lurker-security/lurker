"""Run the installed LUKS1 lifecycle on one assigned DragonFly partition."""

import os
from pathlib import Path
import platform
import secrets
import tempfile
from lurker_lab.common.scratch import scratch_root

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bsd.bsd_vault_workload import verify_bsd_vault_access, verify_bsd_vault_namespace, verify_bsd_vault_payload
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion, key_for
from .dragonfly_luks1_partition import administrator_dragonfly_luks1_partition_source
from .dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE, DRAGONFLY_LUKS1_MOUNTS
from .dragonfly_plain_fuse import require_dragonfly_fuse_tools
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.packages.pkg_guard import root_path
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = 'dragonfly-luks1-partition'
PHASES = ('write', 'append', 'verify')


def dragonfly_luks1_partition_recipe(filesystem):
    if filesystem not in DRAGONFLY_LUKS1_MOUNTS:
        raise ValueError('DragonFly LUKS1 requires a native partition filesystem')
    assertions = [assertion(label) for label in ('installed-artifact-match', 'pinned-inputs-match', 'native-inventory-readable',
                                                  'assigned-partition-admitted', 'create-terminal-protocol')]
    assertions.extend((assertion('create-exit', 0), assertion('original-luks1-metadata-bound')))
    for phase in PHASES:
        assertions.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                           assertion(phase + '-original-partition-mounted')))
        assertions.extend(assertion(f'payload-{phase}-{step}') for step in payload_actions(phase))
        if phase == 'write':
            assertions.extend(assertion('namespace-' + step) for step in NAMESPACE_ACTIONS)
        if phase == 'verify':
            assertions.extend(assertion(step) for step in ('bsd-owner-access', 'bsd-unrelated-access-denied',
                                                           'bsd-filesystem-features-recorded'))
        assertions.extend((assertion(phase + '-original-identity-before-close'), assertion(phase + '-close-exit', 0),
                           assertion(phase + '-partition-released')))
    assertions.extend(assertion(step) for step in ('installed-source-unchanged', 'native-inventory-restored', 'cleanup-complete'))
    key = f'dragonflybsd/V01/luks1/{filesystem}/inner/device/mixed/cli/passphrase/aes/default'
    return {'schema': 1, 'id': 'V01', 'host': 'dragonflybsd', 'suite': 'storage', 'operation': OPERATION,
            'key': key, 'artifact_kind': 'installed', 'timeout_seconds': 3600,
            'requires': [key_for('dragonflybsd', 'B05'), key.replace('/inner/device/', '/inner/file/')],
            'fixture': 'assigned-gpt-partition', 'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'inputs': storage_sources(), 'filesystem': filesystem}, 'assertions': assertions}


class DragonFlyLuks1Partition:
    def __init__(self, case, inputs, identity, state, owner, assignment, admin):
        self.case, self.inputs, self.identity, self.package, self.owner = case, inputs, identity, state, owner
        self.assignment, self.partition, self.metadata, self.current = assignment, None, None, None
        self.environment = private_environment(case, inputs)
        self.binary = installed_candidate(case, state)
        self.admin, self.sudo = admin, str(root_path(identity.sudo, single=True))
        self.filesystem = case.recipe['parameters']['filesystem']
        self.program = administrator_dragonfly_luks1_partition_source(self.filesystem)

    def observe(self, action, label, *, cleanup=False):
        request = {'schema': 1, 'action': action, 'lock': self.owner, 'assignment': self.assignment,
                   'partition': self.partition, 'target': self.mountpoint if action == 'mounted' else None}
        if self.filesystem in DRAGONFLY_ENCRYPTED_FUSE:
            request['closed_crypt'] = (self.current['mounted']['crypt']['path']
                                       if action in {'idle', 'header'} and self.current else None)
        argv = [self.sudo, '-n', '--', self.admin, '-I', '-S', '-B', '-c', self.program]
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        result = operation(label, argv, self.case.work, self.environment, timeout_seconds=120, control_input=json_bytes(request))
        try:
            report = load_json(bounded_regular_file(result['log'], 65536))
        except (OSError, ValueError):
            report = {}
        self.case.add_evidence(label + '-observation', report)
        if (result['status'] != 'completed' or result['exit'] != 0 or self.case.retained
                or set(report) != {'partition', 'metadata', 'mounted'}
                or self.partition is not None and report['partition'] != self.partition):
            return None
        return report

    def terminal(self, label, operands, prompts, secret):
        case = self.case
        if self.observe('idle', label + '-idle-partition') is None:
            case.check(label + '-terminal-protocol', False, failure_reason='timeout' if case.retained else 'assertion')
        argv = [self.sudo, '-n', '--', self.binary, *operands]
        result = case.private_terminal_operation(label, argv, case.work, self.environment, self.inputs,
                                                 prompts, [secret] * len(prompts), timeout_seconds=600)
        terminal_check(case, label + '-terminal-protocol', result)
        case.check(label + '-exit', result['exit'])

    def read_mount_authority(self, path):
        if self.current is None or path != self.mountpoint:
            raise ValueError('DragonFly partition authority requires the original mounted case path')
        return self.current['mounted']['mount']

    def exercise(self, payloads):
        case = self.case
        source = self.partition['source']
        secret = secrets.token_urlsafe(32).encode('ascii')
        self.terminal('create', ['create', '--method', 'luks1', '--cipher', 'aes', '--filesystem', self.filesystem, '--force', source],
                      ['Passphrase: ', 'Confirm passphrase: '], secret)
        observed = self.observe('header', 'created-partition')
        self.metadata = (observed or {}).get('metadata')
        case.check('original-luks1-metadata-bound', self.metadata is not None)
        original_filesystem = None
        for phase in PHASES:
            backend = 'luks1'
            self.terminal(phase, ['mount', '--method', backend, source, self.mountpoint], ['Passphrase: '], secret)
            self.current = self.observe('mounted', phase + '-mapped-partition')
            live = (self.current or {}).get('mounted')
            mount = self.probe.read_mount(self.mountpoint) if live is not None else {}
            native = live['mount'] if live is not None else {}
            case.check(phase + '-original-partition-mounted', live is not None and self.current['metadata'] == self.metadata
                       and mount['root'] == native['root'] and mount['root']['uid'] == self.identity.uid
                       and mount['root']['gid'] == os.getgid() and mount['root']['mode'] == 0o40700
                       and mount['mount_id'] == 'fsid:' + native['fsid'] and mount['source'] == native['source']
                       and original_filesystem in (None, live['filesystem']))
            original_filesystem = live['filesystem']
            verify_bsd_vault_payload(self, phase, mount, payloads)
            if phase == 'write':
                verify_bsd_vault_namespace(self, mount, payloads, 'dragonfly-luks1-partition-namespace')
            if phase == 'verify':
                self.point = Path(self.mountpoint)
                file_modes = (0o100600, 0o100700) if self.filesystem in {'exfat', 'ntfs'} else (0o100600,)
                verify_bsd_vault_access(self, mount, payloads, file_modes=file_modes)
            case.check(phase + '-original-identity-before-close', self.observe('mounted', phase + '-before-close') == self.current
                       and self.probe.read_mount(self.mountpoint) == mount)
            case.command(phase + '-close-exit', self.close_argv, case.work, self.environment)
            released = self.observe('header', phase + '-closed-partition')
            case.check(phase + '-partition-released', (released or {}).get('metadata') == self.metadata)
            self.current = None
        installed = installed_package_unchanged(self.package)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])

    def finish(self, before, mountpoint, original_leaf):
        case = self.case
        restored = clean = False
        if not case.retained:
            closed = self.observe('idle', 'cleanup-partition-idle', cleanup=True)
            if closed is None and self.current is not None and not case.retained:
                active = self.observe('mounted', 'cleanup-original-partition', cleanup=True)
                if active == self.current and active['metadata'] == self.metadata:
                    result = case.cleanup_operation('cleanup-normal-luks1-close', self.close_argv, case.work, self.environment)
                    if result['exit'] == 0:
                        closed = self.observe('idle', 'cleanup-closed-partition', cleanup=True)
            if closed is not None and not case.retained:
                _, after = capture_storage(case, self.inputs, self.identity, self.environment, 'storage-after', cleanup=True)
                restored = before == after
                if restored and mount_root_metadata(mountpoint.lstat()) == original_leaf and not any(mountpoint.iterdir()):
                    mountpoint.rmdir()
                    mountpoint.parent.rmdir()
                    clean = cleanup_private_trees(case)['clean']
        case.cleanup = 'clean' if clean else 'retained'
        if not clean and not case.retained:
            case.retained.append({'kind': OPERATION, 'operation': self.partition['source'], 'reason': 'protocol'})
        return restored, clean

    def run(self, archive):
        case = self.case
        payloads = load_payload_inputs(str(prepare_storage_case_inputs(case, archive)))
        _, before = capture_storage(case, self.inputs, self.identity, self.environment, 'storage-before')
        if before.get('valid') is not True and not case.retained:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', before.get('valid') is True)
        admitted = self.observe('admit', 'assigned-partition')
        if admitted is None and not case.retained:
            case.block('device', {'capability': 'verified-idle-dragonfly-gpt-partition'})
        case.check('assigned-partition-admitted', admitted is not None)
        self.partition = admitted['partition']
        _, self.probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        self.probe.dragonfly_authority = self.read_mount_authority
        parent = Path(tempfile.mkdtemp(prefix='lurker-v01-', dir=scratch_root()))
        mountpoint = parent / 'mnt'
        mountpoint.mkdir(mode=0o700)
        self.mountpoint = str(mountpoint)
        original_leaf = mount_root_metadata(mountpoint.lstat())
        self.close_argv = [self.sudo, '-n', '--', self.binary, 'unmount', '--method', 'luks1', self.mountpoint]
        case.cleanup = 'unknown'
        try:
            self.exercise(payloads)
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('native-luks1-partition-error', {'error_type': type(error).__name__})
            case.check(case.recipe['assertions'][len(case.steps)]['id'], None)
        finally:
            try:
                restored, clean = self.finish(before, mountpoint, original_leaf)
            except (OSError, ValueError, TypeError, KeyError) as error:
                restored = clean = False
                case.cleanup = 'retained'
                if not case.retained:
                    case.retained.append({'kind': OPERATION, 'operation': self.partition['source'], 'reason': 'protocol'})
                case.add_evidence('native-luks1-partition-cleanup-error', {'error_type': type(error).__name__})
        case.check('native-inventory-restored', restored)
        case.check('cleanup-complete', clean)


def dragonfly_luks1_partition_case(case, inputs, identity, state, archive, owner, assignments):
    expected = dragonfly_luks1_partition_recipe(case.recipe['parameters']['filesystem'])
    if (case.recipe != expected or case.planned['key'] != expected['key'] or case.status != 'PASS' or case.retained
            or identity.system != platform.system() or identity.system != 'DragonFly' or identity.host_id != 'dragonflybsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid or identity.sudo != '/usr/local/bin/sudo'
            or not isinstance(owner, dict) or owner.get('host_id') != 'dragonflybsd' or owner.get('uid') != identity.uid
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
        raise ValueError('DragonFly LUKS1 partition requires its original assigned login, lock, and recipe')
    case.guard()
    devices = [item for item in assignments if item['kind'] == 'guest-disk' and item['transport'] == 'ata'
               and 'partition_uuid' in item]
    if len(devices) != 1:
        case.block('device', {'capability': 'assigned-dragonfly-ata-gpt-partition', 'assignments': len(devices)})
    try:
        admin = administrator_python()
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-administrator-python'})
    filesystem = case.recipe['parameters']['filesystem']
    if filesystem in DRAGONFLY_ENCRYPTED_FUSE:
        require_dragonfly_fuse_tools(case, filesystem)
    DragonFlyLuks1Partition(case, inputs, identity, state, owner, devices[0], admin).run(archive)
