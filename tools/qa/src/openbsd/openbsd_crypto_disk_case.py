"""Run the installed OpenBSD CRYPTO and RAID1C lifecycles on assigned disks."""

import os
from pathlib import Path
import platform
import secrets
import tempfile
from lurker_lab.common.scratch import scratch_root

from lurker_lab.common.records import json_bytes

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.bsd.bsd_file_lifecycle import BSD_FILE_ASSERTIONS
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bsd.bsd_vault_workload import verify_bsd_vault_access, verify_bsd_vault_namespace, verify_bsd_vault_payload
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.planning.execution_order import with_file_prerequisite
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from .openbsd_assigned_disk import administrator_openbsd_whole_disk_source, openbsd_whole_assignment
from .openbsd_crypto_disk import OPENBSD_CRYPTO_DISK_FILESYSTEMS, administrator_openbsd_crypto_disk_source
from .openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS, require_openbsd_exchange_tools
from lurker_lab.common.openbsd_guard import administrator_python, root_path
from .openbsd_mount import administrator_mount_source
from .openbsd_raid1c_disk import administrator_openbsd_raid1c_disk_source
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = 'openbsd-crypto-device'
RAID1C_DEVICE = 'openbsd-raid1c-device'
PHASES = ('write', 'append', 'verify')


def openbsd_crypto_disk_recipe(filesystem, *, backend='softraid'):
    if filesystem not in OPENBSD_CRYPTO_DISK_FILESYSTEMS or backend not in {'softraid', 'raid1c'}:
        raise ValueError('OpenBSD physical softraid requires its assigned native backend and filesystem')
    mirror = backend == 'raid1c'
    checks = [assertion(name) for name in ('installed-artifact-match', 'pinned-inputs-match', 'storage-inventory-readable',
                                          'assigned-whole-disk-ready', 'create-terminal-protocol')]
    checks.extend((assertion('create-exit', 0), assertion('assigned-disk-released-after-create')))
    if mirror:
        checks.append(assertion('physical-mirror-descriptor-bound'))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-original-disk-mounted')))
        checks.extend(assertion(f'payload-{phase}-{action}') for action in payload_actions(phase))
        if phase == 'write':
            checks.extend(assertion('namespace-' + action) for action in NAMESPACE_ACTIONS)
        if phase == 'verify':
            checks.extend(assertion(name) for name in BSD_FILE_ASSERTIONS)
        checks.extend((assertion(phase + '-identity-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-native-mapping-released')))
    checks.extend(assertion(name) for name in ('installed-source-unchanged', 'native-inventory-restored', 'cleanup-complete'))
    return {'schema': 1, 'key': f'openbsd/V01/{backend}/{filesystem}/inner/device/mixed/cli/passphrase/aes/default',
            'id': 'V01', 'host': 'openbsd', 'suite': 'storage', 'operation': RAID1C_DEVICE if mirror else OPERATION,
            'artifact_kind': 'installed', 'timeout_seconds': 3600, 'requires': [key_for('openbsd', 'B05')],
            'fixture': 'assigned-openbsd-whole-disk-pair' if mirror else 'assigned-openbsd-whole-disk',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'filesystem': filesystem, 'inputs': storage_sources()}, 'assertions': checks}


def openbsd_disk_preserved(before, after, *, initialize=False):
    return ({key: value for key, value in before.items() if key != 'duid'}
            == {key: value for key, value in after.items() if key != 'duid'}
            and (before['duid'] == after['duid'] or initialize and before['duid'] is None and after['duid'] is not None)
            and (not initialize or after['duid'] is not None))


class OpenBSDSoftraidDiskCase:
    def __init__(self, case, inputs, identity, state, owner, assignments, backend):
        self.case, self.inputs, self.identity, self.state = case, inputs, identity, state
        self.owner, self.assignments, self.backend = owner, assignments, backend
        self.filesystem = case.recipe['parameters']['filesystem']
        self.binary = installed_candidate(case, state)
        self.environment = private_environment(case, inputs)
        self.sudo = [str(root_path(identity.sudo, single=True)), '-n', '--']
        self.admin = administrator_python()
        self.assigned = None
        self.descriptor = None
        self.initial_descriptors = []
        self.closing = False
        self.mount_observations = 0

    def native(self, label, program, fields, *, cleanup=False):
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        request = {'schema': 1, 'lock': self.owner, **fields}
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', program]
        result = operation(label, argv, self.case.work, self.environment, timeout_seconds=110,
                           control_input=json_bytes(request))
        if result['status'] != 'completed' or self.case.retained or result['exit'] != 0:
            raise ValueError('OpenBSD assigned disk authority did not complete')
        return load_json(bounded_regular_file(result['log'], 65536))

    def mirror_native(self, label, action, *, cleanup=False, **fields):
        return self.native(label, administrator_openbsd_raid1c_disk_source(self.filesystem),
                           {'assignments': self.assignments, 'action': action, **fields}, cleanup=cleanup)

    def observe_idle(self, label, *, cleanup=False):
        if self.backend == 'raid1c':
            return self.mirror_native(label, 'idle', cleanup=cleanup)
        record = self.native(label, administrator_openbsd_whole_disk_source(),
                             {'assignment': self.assignments[0], 'idle': True}, cleanup=cleanup)
        return {'assigned': [record], 'descriptors': []}

    def observe_open(self, label, *, cleanup=False):
        if self.backend == 'raid1c':
            return self.mirror_native(label, 'mounted', cleanup=cleanup, path=self.mountpoint)
        record = self.native(label, administrator_openbsd_crypto_disk_source(self.filesystem),
                             {'assignment': self.assignments[0], 'path': self.mountpoint}, cleanup=cleanup)
        return record | {'assigned': [record['assigned']]}

    def read_mount(self, path):
        if path != self.mountpoint:
            raise ValueError('OpenBSD physical softraid requires the assigned mountpoint')
        self.mount_observations += 1
        return self.native(f'device-mount-statfs-{self.mount_observations}', administrator_mount_source(), {'path': path})

    def terminal(self, label, operands, password):
        check = label + '-before-command'
        if self.backend == 'raid1c' and label != 'create':
            current = self.mirror_native(check, 'descriptor', baseline=self.initial_descriptors)
            expected = {'assigned': self.assigned, 'descriptor': self.descriptor}
        else:
            current = self.observe_idle(check)
            expected = {'assigned': self.assigned, 'descriptors': self.initial_descriptors}
        if current != expected:
            raise ValueError('OpenBSD assigned disk or mirror descriptor changed before the command')
        prompts = ['Passphrase: ', 'Confirm passphrase: '] if label == 'create' else ['Passphrase: ']
        result = self.case.private_terminal_operation(label, [*self.sudo, self.binary, *operands], self.case.work,
                                                      self.environment, self.inputs, prompts, [password] * len(prompts),
                                                      timeout_seconds=300)
        terminal_check(self.case, label + '-terminal-protocol', result)
        self.case.check(label + '-exit', result['exit'])

    def exercise(self, payloads):
        case = self.case
        password = secrets.token_urlsafe(32).encode('ascii')
        device = self.assigned[0]['source']
        member = ['--member', self.assigned[1]['source']] if self.backend == 'raid1c' else []
        self.terminal('create', ['create', '--method', self.backend, '--filesystem', self.filesystem, '--force', *member, device],
                      password)
        created = self.observe_idle('created-disk')['assigned']
        case.add_evidence('created-disk-identity', created)
        case.check('assigned-disk-released-after-create', all(openbsd_disk_preserved(disk, current, initialize=True)
                   for disk, current in zip(self.assigned, created, strict=True)))
        self.assigned = created
        if self.backend == 'raid1c':
            descriptor = self.mirror_native('created-mirror-descriptor', 'descriptor', baseline=self.initial_descriptors)
            case.add_evidence('physical-mirror-descriptor', descriptor)
            case.check('physical-mirror-descriptor-bound', descriptor['assigned'] == self.assigned)
            self.descriptor = descriptor['descriptor']
        original = None
        for phase in PHASES:
            self.closing = False
            options = ['--method', self.backend, *member] if phase == 'write' else []
            self.terminal(phase, ['mount', *options, device, self.mountpoint], password)
            snapshot = self.observe_open(phase + '-native-mapping')
            mount = self.probe.read_mount(self.mountpoint)
            facts = snapshot['filesystem']
            case.add_evidence(phase + '-physical-crypto', snapshot)
            case.check(phase + '-original-disk-mounted', snapshot['assigned'] == self.assigned
                       and facts['filesystem'] == self.filesystem and original in (None, facts)
                       and mount['mount_id'] == 'fsid:' + snapshot['mount']['fsid']
                       and all(mount[field] == snapshot['mount'][field] for field in
                               ('root', 'source', 'filesystem', 'mountpoint', 'readonly'))
                       and (mount['root']['uid'], mount['root']['gid'], mount['root']['mode'])
                       == (self.identity.uid, os.getgid(), 0o40700))
            original = facts
            verify_bsd_vault_payload(self, phase, mount, payloads)
            if phase == 'write':
                verify_bsd_vault_namespace(self, mount, payloads, 'crypto-device-namespace', inner_filesystem=self.filesystem)
            if phase == 'verify':
                modes = (0o100600, 0o100700) if self.filesystem in OPENBSD_EXCHANGE_TOOLS else (0o100600,)
                verify_bsd_vault_access(self, mount, payloads, file_modes=modes)
            case.check(phase + '-identity-before-close', self.observe_open(phase + '-before-close') == snapshot
                       and self.probe.read_mount(self.mountpoint) == mount)
            self.closing = True
            case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(phase + '-native-mapping-released', self.observe_idle(phase + '-closed-disk')['assigned'] == self.assigned)
        installed = installed_package_unchanged(self.state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])

    def close_argv(self):
        return [*self.sudo, self.binary, 'unmount', '--method', self.backend, self.mountpoint]

    def cleanup(self, before, underlay):
        if self.case.retained:
            return False, False
        try:
            idle = self.observe_idle('final-idle-assigned-disk', cleanup=True)
        except (OSError, ValueError):
            installed = installed_package_unchanged(self.state)
            if self.closing or not installed['bytes_match'] or not installed['admin_owned']:
                return False, False
            mounted = self.observe_open('cleanup-owned-physical-crypto', cleanup=True)
            if mounted['assigned'] != self.assigned:
                return False, False
            self.closing = True
            self.case.cleanup_operation('cleanup-close-physical-crypto', self.close_argv(), self.case.work,
                                        self.environment, timeout_seconds=110)
            idle = self.observe_idle('cleanup-idle-assigned-disk', cleanup=True)
        _, after = capture_storage(self.case, self.inputs, self.identity, self.environment, 'storage-after', cleanup=True)
        devices = {disk['disk']: disk['duid'] for disk in idle['assigned']}
        expected = before | {'disks': [row | {'duid': devices[row['device']]} if row['device'] in devices else row
                                        for row in before['disks']]}
        restored = idle['assigned'] == self.assigned and after == expected
        if not restored or self.case.retained or mount_root_metadata(self.point.lstat()) != underlay:
            return restored, False
        if self.descriptor is not None:
            result = self.mirror_native('retire-mirror-descriptor', 'retire', cleanup=True,
                                        baseline=self.initial_descriptors, record=self.descriptor)
            if result != {'assigned': self.assigned, 'descriptor': self.descriptor}:
                return restored, False
        elif idle['descriptors'] != self.initial_descriptors:
            return restored, False
        self.point.rmdir()
        self.point.parent.rmdir()
        return restored, cleanup_private_trees(self.case)['clean']

    def run(self, archive):
        case = self.case
        payloads = load_payload_inputs(str(prepare_storage_case_inputs(case, archive)))
        _, before = capture_storage(case, self.inputs, self.identity, self.environment, 'storage-before')
        if before.get('valid') is not True and not case.retained:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('storage-inventory-readable', before.get('valid') is True)
        try:
            ready = self.observe_idle('assigned-disk')
            self.assigned, self.initial_descriptors = ready['assigned'], ready['descriptors']
        except (OSError, ValueError):
            if not case.retained:
                case.block('device', {'capability': 'verified-idle-openbsd-scsi-whole-disk'})
        if (self.assigned is not None and (self.backend == 'raid1c' or self.filesystem in OPENBSD_EXCHANGE_TOOLS)
                and any(disk['sector_bytes'] != 512 for disk in self.assigned)):
            case.block('device', {'capability': 'openbsd-softraid-512-byte-sectors',
                                  'sector_bytes': [disk['sector_bytes'] for disk in self.assigned]})
        case.check('assigned-whole-disk-ready', self.assigned is not None)
        case.add_evidence('assigned-disk-identity', self.assigned)
        _, self.probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        self.probe.openbsd_authority = self.read_mount
        parent = Path(tempfile.mkdtemp(prefix='lurker-v01-', dir=scratch_root()))
        self.point = parent / 'mnt'
        self.point.mkdir(mode=0o700)
        self.mountpoint = str(self.point)
        underlay = mount_root_metadata(self.point.lstat())
        case.cleanup = 'unknown'
        try:
            self.exercise(payloads)
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('physical-crypto-observation-error', {'error_type': type(error).__name__, 'problem': str(error)})
            case.check(case.recipe['assertions'][len(case.steps)]['id'], None)
        finally:
            try:
                restored, clean = self.cleanup(before, underlay)
            except (OSError, ValueError, KeyError, TypeError):
                restored, clean = False, False
            case.cleanup = 'clean' if clean else 'retained'
            if not clean and not case.retained:
                case.retained.append({'kind': 'openbsd-physical-softraid-fixture',
                                      'operation': self.assigned[0]['source'], 'reason': 'protocol'})
        case.check('native-inventory-restored', restored)
        case.check('cleanup-complete', clean)


def openbsd_crypto_disk_case(case, inputs, identity, state, archive, owner, assignments):
    filesystem = case.recipe['parameters']['filesystem']
    backend = 'raid1c' if case.recipe['operation'] == RAID1C_DEVICE else 'softraid'
    expected = openbsd_crypto_disk_recipe(filesystem, backend=backend)
    if case.plan['schema'] == 3:
        expected = with_file_prerequisite(expected)
    if (identity.system != platform.system() or identity.system != 'OpenBSD' or identity.host_id != 'openbsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid or identity.sudo != '/usr/local/bin/sudo'
            or case.recipe != expected or case.planned['key'] != case.recipe['key']
            or case.retained or case.status != 'PASS' or not isinstance(owner, dict)
            or (owner.get('host_id'), owner.get('uid'), owner.get('boot'), owner.get('machine'))
            != (identity.host_id, identity.uid, identity.boot, identity.machine)):
        raise ValueError('OpenBSD physical CRYPTO requires its original installed case and login')
    case.guard()
    # Select by site order before validation. Dropping a bad first entry
    # would redirect destructive CRYPTO creation to another disk.
    disks = [disk for disk in assignments if disk['kind'] == 'guest-disk' and 'partition_uuid' not in disk]
    selected = disks if backend == 'raid1c' else disks[:1]
    if (len(disks) not in ({2} if backend == 'raid1c' else {1, 2})
            or not all(openbsd_whole_assignment(disk) for disk in selected)):
        capability = 'two-assigned-openbsd-scsi-whole-disks' if backend == 'raid1c' else 'assigned-openbsd-scsi-whole-disk'
        case.block('device', {'capability': capability, 'assignments': len(disks)})
    if filesystem in OPENBSD_EXCHANGE_TOOLS:
        require_openbsd_exchange_tools(case, filesystem)
    try:
        worker = OpenBSDSoftraidDiskCase(case, inputs, identity, state, owner, selected, backend)
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-openbsd-administrator-tools'})
    worker.run(archive)
