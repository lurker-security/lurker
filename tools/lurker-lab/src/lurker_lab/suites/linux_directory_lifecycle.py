"""Check the installed Linux directory vault on a verified plain Btrfs fixture."""

import os
import platform

from lurker_lab.common.records import json_bytes
from .bsd_reader_admin import bounded_regular_file
from .bundles import load_json
from .catalog import LINUX, assertion
from .directory_preferences import directory_preferences_recipe
from .linux_directory_access import directory_access_and_features
from .linux_directory_payload import directory_payload_actions
from .linux_preferences import LinuxPreferences
from .linux_plain_btrfs import FORMATTERS
from .opensuse_ufs2_access import unrelated_account
from .payload_spec import storage_sources
from .qualification_scope import DIRECTORY_ENGINES
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'linux-directory-lifecycle'
PHASES = ('write', 'append', 'verify')


def linux_directory_lifecycle_recipe(host, backend, filesystem='btrfs', *, identifier='V02'):
    if (host not in LINUX or backend not in DIRECTORY_ENGINES or filesystem not in {*FORMATTERS, 'ufs2'}
            or identifier not in ('V02', 'L05') or identifier == 'L05' and filesystem != 'ufs2'):
        raise ValueError('Directory lifecycle requires its assigned Linux host and engine')
    recipe = directory_preferences_recipe(host, backend, filesystem, OPERATION)
    recipe.update(id=identifier, suite='platform' if identifier == 'L05' else 'storage',
                  key=recipe['key'].replace('/R02/', f'/{identifier}/'))
    recipe['parameters']['inputs'] = storage_sources()
    if filesystem != 'btrfs':
        recipe['parameters']['filesystem'] = filesystem
    names = ['installed-artifact-match']
    if filesystem == 'ntfs':
        names.append('native-ntfs-ready')
    if filesystem == 'ufs2':
        names.extend(('corrected-ufs2-driver-match', 'ufs-formatter-ready'))
    names.extend(('pinned-inputs-match', 'native-inventory-readable', f'plain-{filesystem}-backing', 'create-terminal-protocol'))
    checks = [assertion(name) for name in names]
    checks.extend((assertion('create-exit', 0), assertion('ciphertext-directory-owned')))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified')))
        for action in directory_payload_actions(phase):
            checks.append(assertion(phase + '-payload-' + action))
        if phase == 'write':
            checks.extend(assertion('namespace-payload-' + action) for action in directory_payload_actions('namespace'))
        if phase == 'verify':
            checks.extend(assertion(name) for name in ('directory-owner-access', 'directory-unrelated-access-denied',
                                                       'directory-feature-observations-recorded'))
        checks.extend((assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-detached')))
    checks.extend(assertion(name) for name in (f'plain-{filesystem}-retired', 'native-inventory-restored', 'cleanup-complete'))
    recipe['assertions'] = checks
    return recipe


def directory_payload_receipt(value, result, mount, phase, uid, gid):
    actions = directory_payload_actions(phase)
    if (not isinstance(value, dict) or set(value) != {'schema', 'pid', 'uid', 'gid', 'receipt'}
            or type(value['schema']) is not int or value['schema'] != 1
            or (value['pid'], value['uid'], value['gid']) != (result['process']['pid'], uid, gid)):
        raise ValueError('Directory payload receipt differs from its assigned worker')
    receipt = value['receipt']
    entries = receipt['actions']
    status = receipt['status']
    if (receipt['phase'] != phase or receipt['mount'] != mount or (receipt['uid'], receipt['gid']) != (uid, gid)
            or not entries or tuple(entry['id'] for entry in entries) != actions[:len(entries)]
            or any(entry['status'] != 'PASS' or entry['mount_before'] != mount or entry['mount_after'] != mount
                   for entry in entries[:-1])):
        raise ValueError('Directory payload receipt differs from its frozen actions or mount')
    last = entries[-1]
    if status == 'PASS' and len(entries) == len(actions) and receipt['first_failure'] is None and result['exit'] == 0:
        if last['status'] == 'PASS' and last['mount_before'] == mount and last['mount_after'] == mount:
            return entries
    if status == 'FAIL' and last['status'] == 'FAIL' and receipt['first_failure'] == last['id'] and result['exit'] == 1:
        return entries
    raise ValueError('Directory payload receipt has an invalid terminal state')


class LinuxDirectoryLifecycle(LinuxPreferences):
    reopen = False

    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        try:
            self.unrelated = unrelated_account()
        except (OSError, KeyError, ValueError) as error:
            case.block('setup', {'capability': 'unrelated-account', 'problem': str(error)})

    def cli_argv(self, action, operands):
        if action == 'mount' and self.reopen:
            return [self.cli, action, '--type', 'auto', *map(str, operands)]
        return super().cli_argv(action, operands)

    def payload(self, phase, mount):
        program = '''import hashlib,runpy,sys
with open(sys.argv[1],'rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
if actual!=sys.argv[2]:raise SystemExit(64)
sys.path.insert(0,sys.argv[1])
runpy.run_module('lurker_lab.suites.linux_directory_payload',run_name='__main__')
'''
        request = {'schema': 1, 'phase': phase, 'mount': mount, 'work': str(self.case.work)}
        argv = [self.inputs.tools['python'], '-I', '-S', '-B', '-c', program,
                str(self.inputs.tools_archive), self.inputs.tools_sha256]
        label = phase + '-payload'
        result = self.case.operation(label, argv, self.case.work, self.environment, timeout_seconds=300,
                                     control_input=json_bytes(request))
        first = label + '-' + directory_payload_actions(phase)[0]
        if result['status'] != 'completed' or self.case.retained:
            self.case.check(first, False, failure_reason='timeout')
        try:
            value = load_json(bounded_regular_file(result['log'], 1024**2))
            self.case.add_evidence(label + '-observation', value)
            entries = directory_payload_receipt(value, result, mount, phase, self.identity.uid, os.getgid())
        except (OSError, ValueError, KeyError, TypeError):
            self.case.check(first, False, log=result['published_log'])
        for entry in entries:
            self.case.check(label + '-' + entry['id'], entry['status'] == 'PASS')

    def exercise(self, secret):
        case = self.case
        self.create_vault(secret)
        for phase in PHASES:
            self.reopen = phase != 'write'
            self.terminal(phase, 'mount', [self.vault, self.point], secret)
            try:
                native = self.observe_mount()
                case.add_evidence(phase + '-native-mount', native)
                matches = self.backing_action('observe', phase + '-backing') == self.backing
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence(phase + '-mount-error', {'problem': str(error)})
                matches = False
            case.check(phase + '-mount-identified', matches)
            self.payload(phase, native)
            if phase == 'write':
                self.payload('namespace', native)
            if phase == 'verify':
                directory_access_and_features(self, native, self.unrelated)
            try:
                matches = (self.observe_mount() == native
                           and self.backing_action('observe', phase + '-backing-before-close') == self.backing)
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence(phase + '-close-mount-error', {'problem': str(error)})
                matches = False
            case.check(phase + '-volume-before-close', matches)
            case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(phase + '-detached', not os.path.ismount(self.point) and not self.session_remains())


def linux_directory_lifecycle_case(case, inputs, identity, state, owner, archive):
    parameters = case.recipe['parameters']
    expected = linux_directory_lifecycle_recipe(identity.host_id, parameters['backend'], parameters.get('filesystem', 'btrfs'),
                                                identifier=case.recipe['id'])
    if (identity.system != platform.system() or identity.system != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory lifecycle requires its original Linux login and recipe')
    lifecycle = LinuxDirectoryLifecycle(case, inputs, identity, state, owner)
    prepare_storage_case_inputs(case, archive)
    lifecycle.run()
