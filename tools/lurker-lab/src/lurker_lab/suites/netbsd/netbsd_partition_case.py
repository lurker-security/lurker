"""Exercise the installed NetBSD CGD CLI on its assigned GPT data wedge."""

import hashlib
import os
from pathlib import Path
import platform
import pwd
import secrets

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bsd.bsd_file_lifecycle import observe_pathconf_feature
from lurker_lab.suites.bsd.bsd_storage_access import unrelated_bsd_access_denied
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.cases import ObserverError
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.planning.execution_order import with_file_prerequisite
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.mounted_identity import MountGuard, mounted_mode_matches
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS, protected_payload_snapshot, run_namespace_phase
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, payload_actions, run_payload_phase
from lurker_lab.common.checks.native_probe import NativeProbeTimeout
from .netbsd_cgd_chain import (CGD_DISKLABEL_MOUNTS, CGD_EXTENT_CHECK_FILESYSTEMS, CGD_REFUSE_FILESYSTEMS,
                               require_netbsd_cgd_tools)
from .netbsd_guard import administrator_python, root_path
from .netbsd_partition_fixture import administrator_wedge_source
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = 'netbsd-cgd-partition'
PHASES = ('write', 'append', 'verify')


def netbsd_partition_recipe(identifier='N02', *, filesystem='ufs2'):
    if (identifier not in {'N02', 'V01'} or filesystem not in {'ufs1', 'ufs2', *CGD_DISKLABEL_MOUNTS}
            or identifier == 'N02' and filesystem != 'ufs2'):
        raise ValueError('NetBSD CGD requires its assigned partition case')
    checks = [assertion('installed-artifact-match')]
    if filesystem == 'ntfs':
        checks.append(assertion('ntfs-prerequisites-ready'))
    checks.extend(assertion(name) for name in ('pinned-inputs-match', 'storage-inventory-readable', 'assigned-gpt-wedge-ready',
                                               'private-mountpoint-ready', 'create-terminal-protocol'))
    checks.extend((assertion('create-exit', 0), assertion('uuid-recovery-record-bound')))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-original-wedge-mounted')))
        checks.extend(assertion(phase + '-payload-' + action) for action in payload_actions(phase))
        if identifier == 'V01' and phase == 'write':
            checks.extend(assertion('namespace-payload-' + action) for action in NAMESPACE_ACTIONS)
        if identifier == 'V01' and phase == 'verify':
            checks.extend(assertion(name) for name in ('bsd-owner-access', 'bsd-unrelated-access-denied',
                                                       'bsd-filesystem-features-recorded'))
        checks.extend((assertion(phase + '-identity-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-native-mapping-released')))
    checks.extend(assertion(name) for name in ('installed-source-unchanged', 'native-inventory-restored', 'cleanup-complete'))
    parameters = {'inputs': storage_sources()}
    if filesystem != 'ufs2':
        parameters['filesystem'] = filesystem
    return {'schema': 1, 'key': f'netbsd/{identifier}/cgd/{filesystem}/inner/device/mixed/cli/passphrase/aes/default',
            'id': identifier, 'host': 'netbsd', 'suite': 'storage' if identifier == 'V01' else 'platform',
            'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 3600, 'requires': [key_for('netbsd', 'B05')], 'fixture': 'assigned-gpt-wedge',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': parameters, 'assertions': checks}


class NetBsdPartitionCase:
    def __init__(self, case, inputs, identity, state, owner, assignment):
        self.case, self.inputs, self.identity, self.state = case, inputs, identity, state
        self.filesystem = case.recipe['parameters'].get('filesystem', 'ufs2')
        self.assignment = assignment
        self.transaction = hashlib.sha256((case.plan_sha256 + '/' + case.planned['key']).encode()).hexdigest()[:32]
        self.owner = owner
        self.partition = self.parameters = self.mapping = None
        self.pool = None
        self.binary = installed_candidate(case, state)
        self.environment = private_environment(case, inputs)
        self.sudo = [str(root_path(identity.sudo, single=True)), '-n', '--']
        self.admin = [*self.sudo, administrator_python(), '-I', '-S', '-B', '-c', administrator_wedge_source(self.filesystem)]

    def observe(self, action, label, *, cleanup=False):
        request = {'schema': 1, 'action': action, 'lock': self.owner, 'transaction': self.transaction,
                   'assignment': self.assignment, 'partition': self.partition, 'parameters': self.parameters}
        if self.filesystem == 'zfs':
            request['pool'] = self.pool
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        result = operation(label + '-observation', self.admin, self.case.work, self.environment,
                           timeout_seconds=90, control_input=json_bytes(request))
        try:
            observation = load_json(bounded_regular_file(result['log'], 65536))
        except (OSError, ValueError):
            observation = {}
        self.case.add_evidence(label, observation)
        return observation if result['exit'] == 0 and not self.case.retained else None

    def terminal(self, label, operands, prompts, credential):
        # NetBSD can reassign a dk number between normal closes.
        closed = self.observe('closed', label + '-before-command')
        if closed != {'partition': self.partition, 'parameters': self.parameters,
                      'mountpoint': self.mountpoint, 'mapping': None}:
            raise ObserverError('the original idle CGD wedge could not be verified before ' + label)
        result = self.case.private_terminal_operation(label, [*self.sudo, self.binary, *operands], self.case.work,
                                                      self.environment, self.inputs, prompts, [credential] * len(prompts),
                                                      timeout_seconds=600)
        terminal_check(self.case, label + '-terminal-protocol', result)
        self.case.check(label + '-exit', result['exit'])

    def exercise_payload(self, phase, mount, inputs):
        case = self.case
        actions = NAMESPACE_ACTIONS if phase == 'namespace' else payload_actions(phase)
        try:
            with MountGuard(self.mountpoint, mount, self.identity.uid, self.probe) as guard:
                journal = case.work / ('mounted-' + phase)
                if phase == 'namespace':
                    receipt = run_namespace_phase(guard, inputs, 'write', journal)
                else:
                    receipt = run_payload_phase(guard, inputs, phase, journal)
        except PayloadFailure as error:
            receipt = error.receipt
        except NativeProbeTimeout as error:
            case.retained.append({'kind': 'process', **error.activity, 'reason': 'timeout'})
            case.check(phase + '-payload-' + actions[0], False, failure_reason='timeout')
        case.add_evidence(phase + '-payload', receipt)
        entries = receipt['actions']
        for index, action in enumerate(actions):
            case.check(phase + '-payload-' + action, index < len(entries) and entries[index]['id'] == action
                       and entries[index]['status'] == 'PASS')

    def exercise_access(self, mount, observed, inputs):
        case = self.case
        with MountGuard(self.mountpoint, mount, self.identity.uid, self.probe) as guard:
            snapshot = protected_payload_snapshot(guard, inputs, 'verify')
            root = mount['root']
            disklabel = self.filesystem in CGD_DISKLABEL_MOUNTS
            file_modes = (0o100700,) if self.filesystem in {'ntfs', 'fat32'} else (0o100600,)
            if self.filesystem == 'exfat':
                file_modes = (0o100600, 0o100700)
            private = all(item['uid'] == root['uid'] and item['gid'] == root['gid']
                          and any(mounted_mode_matches(mount, item['mode'], mode) for mode in file_modes)
                          for item in snapshot['files'].values())
            case.add_evidence('bsd-owner-payload', snapshot)
            case.check('bsd-owner-access', snapshot['all_bytes_match'] and private
                       and all(snapshot['root'][name] == root[name] for name in ('uid', 'gid'))
                       and mounted_mode_matches(mount, snapshot['root']['mode'], root['mode']))
            user = pwd.getpwnam('nobody')
            parent = mount_root_metadata(Path(self.mountpoint).parent.lstat())
            probe = self.observe('access', 'verify-unrelated-observation') or {}
            access = probe.pop('access', None)
            case.check('bsd-unrelated-access-denied', probe == observed
                       and unrelated_bsd_access_denied(access, parent, user.pw_uid, user.pw_gid)
                       and guard.check(writable=True) == mount)
            case.add_evidence('bsd-filesystem-features', {
                'journal': {'status': 'unknown' if disklabel else 'supported', 'wapbl': not disklabel},
                'copy-on-write': observe_pathconf_feature(guard.descriptor, ('PC_CLONE', 'PC_REFLINK')),
                'acl': observe_pathconf_feature(guard.descriptor, ('PC_ACL_EXTENDED', 'PC_ACL_NFS4')),
            })
            case.check('bsd-filesystem-features-recorded', guard.check(writable=True) == mount)

    def exercise(self, inputs):
        case = self.case
        secret = secrets.token_urlsafe(32).encode('ascii')
        self.terminal('create', ['create', '--type', 'cgd', '--filesystem', self.filesystem, '--force', self.partition['source']],
                      ['Passphrase:', 'Confirm passphrase:'], secret)
        closed = self.observe('closed', 'created-wedge')
        self.parameters = (closed or {}).get('parameters')
        case.check('uuid-recovery-record-bound', self.parameters is not None)
        original_fs = None
        inner = self.filesystem if self.filesystem in CGD_DISKLABEL_MOUNTS else 'ffs'
        for phase in PHASES:
            backend = 'cgd' if phase == 'write' else 'auto'
            self.terminal(phase, ['mount', '--type', backend, self.partition['source'], self.mountpoint], ['Passphrase:'], secret)
            observed = self.observe('open', phase + '-mapped-wedge')
            self.mapping = (observed or {}).get('mapping')
            if self.mapping is not None and self.filesystem == 'zfs':
                self.pool = self.mapping['zfs']['pool']
            mount = self.probe.read_mount(self.mountpoint) if self.mapping else {}
            filesystem = {name: value for name, value in (self.mapping or {}).get(inner, {}).items()
                          if name not in {'raw_partition', 'vdev'}}
            case.check(phase + '-original-wedge-mounted', self.mapping is not None and mount['source'] == self.mapping['mount']['source']
                       and mount['filesystem'] == self.mapping['mount']['type'] and mount['readonly'] is False
                       and mount['root']['uid'] == self.identity.uid and mount['root']['gid'] == os.getgid()
                       and mounted_mode_matches(mount, mount['root']['mode'], 0o40700)
                       and bool(filesystem) and original_fs in (None, filesystem)
                       and (inner not in CGD_EXTENT_CHECK_FILESYSTEMS or filesystem['within_slice'] is True))
            original_fs = filesystem
            self.exercise_payload(phase, mount, inputs)
            if case.recipe['id'] == 'V01' and phase == 'write':
                self.exercise_payload('namespace', mount, inputs)
            if case.recipe['id'] == 'V01' and phase == 'verify':
                self.exercise_access(mount, observed, inputs)
            case.check(phase + '-identity-before-close', self.observe('open', phase + '-before-close') == observed
                       and self.probe.read_mount(self.mountpoint) == mount)
            case.command(phase + '-close-exit', self.close_command, case.work, self.environment)
            case.check(phase + '-native-mapping-released', self.observe('closed', phase + '-closed') is not None)
            self.mapping = None
        installed = installed_package_unchanged(self.state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])

    def finish(self, before):
        case = self.case
        clean = restored = False
        if not case.retained:
            closed = self.observe('closed', 'cleanup-wedge', cleanup=True)
            if closed is None and self.mapping is not None and not case.retained:
                active = self.observe('open', 'cleanup-original-mapping', cleanup=True)
                if active is not None and active['mapping'] == self.mapping:
                    result = case.cleanup_operation('cleanup-normal-cgd-close', self.close_command, case.work, self.environment)
                    if result['exit'] == 0:
                        closed = self.observe('closed', 'cleanup-closed-wedge', cleanup=True)
            if closed is not None and not case.retained:
                retired = self.observe('retire', 'cleanup-retired-wedge', cleanup=True)
                if retired:
                    _, after = capture_storage(case, self.inputs, self.identity, self.environment, 'storage-after', cleanup=True)
                    restored = before == after
                    clean = restored and cleanup_private_trees(case)['clean']
        case.cleanup = 'clean' if clean else 'retained'
        if not clean and not case.retained:
            case.retained.append({'kind': OPERATION, 'transaction': self.transaction, 'reason': 'protocol'})
        return restored, clean


def netbsd_partition_case(case, inputs, identity, state, archive, owner, assignments):
    filesystem = case.recipe['parameters'].get('filesystem', 'ufs2')
    expected = netbsd_partition_recipe(case.recipe['id'], filesystem=filesystem)
    if case.plan['schema'] == 3:
        expected = with_file_prerequisite(expected)
    if (identity.system != platform.system() or identity.system != 'NetBSD' or identity.host_id != 'netbsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected
            or case.planned['key'] != case.recipe['key'] or identity.sudo != '/usr/pkg/bin/sudo'):
        raise ValueError('the CGD partition case requires its original NetBSD login and recipe')
    selected = [device for device in assignments if 'partition_uuid' in device and device['transport'] in {'ata', 'sata'}]
    if len(selected) != 1:
        case.block('device', {'capability': 'assigned-netbsd-ata-gpt-wedge', 'assignments': len(selected)})
    try:
        fixture = NetBsdPartitionCase(case, inputs, identity, state, owner, selected[0])
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-netbsd-administrator-tools'})
    if filesystem == 'ntfs':
        from .netbsd_ntfs_case import admit_ntfs
        admit_ntfs(case, fixture.environment)
    if filesystem in {'hammer2', 'zfs', *CGD_REFUSE_FILESYSTEMS}:
        require_netbsd_cgd_tools(case, filesystem)
    payloads = load_payload_inputs(str(prepare_storage_case_inputs(case, archive)))
    _, before = capture_storage(case, inputs, identity, fixture.environment, 'storage-before')
    if before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('storage-inventory-readable', True)
    _, fixture.probe = case_mount_probe(case, inputs.tools['cc'], fixture.environment)
    prepared = fixture.observe('admit', 'assigned-wedge')
    if prepared is None and not case.retained:
        case.cleanup = 'clean'
        case.block('device', {'capability': 'verified-idle-netbsd-gpt-wedge'})
    case.check('assigned-gpt-wedge-ready', prepared is not None)
    fixture.partition, fixture.mountpoint = prepared['partition'], prepared['mountpoint']
    fixture.close_command = [*fixture.sudo, fixture.binary, 'unmount', '--type', 'cgd', fixture.mountpoint]
    case.cleanup = 'unknown'
    try:
        case.check('private-mountpoint-ready', fixture.observe('prepare', 'private-mountpoint') == prepared)
        fixture.exercise(payloads)
    finally:
        restored, clean = fixture.finish(before)
    case.check('native-inventory-restored', restored)
    case.check('cleanup-complete', clean)
