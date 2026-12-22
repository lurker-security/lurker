"""Run the installed Mac CLI and helper storage lifecycle on native APFS."""

import hashlib
import os
from pathlib import Path
import platform
import secrets

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .macos_image_case import DISKUTIL, HDIUTIL, MacImageLifecycle, image_identity, mount_permissions
from .macos_image_evidence import disk_image_encryption
from lurker_lab.common.formats.macos_images import native_plist
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.mounted_sqlite import sqlite_mount_actions
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, grant_directories
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs, require_sqlite_runtime
from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend
from lurker_lab.suites.storage.storage_helper_frontend import HelperStorageFrontend
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe
from lurker_lab.suites.storage.storage_smoke import storage_original_command_terminal


class MacStorageLifecycle(MacImageLifecycle):
    def __init__(self, case, inputs, identity, state, owner, archive):
        self.case, self.inputs, self.identity, self.state = case, inputs, identity, state
        self.environment = private_environment(case, inputs)
        self.helper = case.recipe['id'] == 'S04'
        self.sqlite = case.recipe['id'] == 'R01'
        self.frontend = self.admit_frontend(owner)
        self.profile_identity = None
        if self.sqlite:
            require_sqlite_runtime(case, inputs, self.environment)
            self.payload_inputs = None
        else:
            self.payload_inputs = prepare_storage_case_inputs(case, archive)
        self.source = case.work / 'payload/image.dmg'
        self.mountpoint = str(self.source.with_name('mnt'))
        self.source_identity = self.volume = self.open_phase = None
        self.original_volume_uuid = None
        self.encrypted_volume = False

    def admit_frontend(self, owner):
        frontend = HelperStorageFrontend if self.helper else CliStorageFrontend
        return frontend(self.case, self.inputs, self.identity, self.state, self.environment, owner=owner)

    def prepare(self):
        case = self.case
        try:
            self.before = self.inventory('native-before')
        except (OSError, ValueError):
            if case.retained:
                case.check('storage-inventory-readable', False)
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('storage-inventory-readable', True)
        grant_directories(case, 'payload')
        for label, path in (('source-parent-admitted', self.source.parent), ('mountpoint-admitted', Path(self.mountpoint))):
            if label == 'mountpoint-admitted':
                path.mkdir(mode=0o700)
            descriptor = open_mount_directory(str(path))
            try:
                info = mount_root_metadata(os.fstat(descriptor))
                case.check(label, info['uid'] == self.identity.uid and info['gid'] == os.getgid()
                           and info['mode'] == 0o40700 and not os.listdir(descriptor))
            finally:
                os.close(descriptor)

    def payload(self, phase):
        case, inputs = self.case, self.inputs
        namespace = phase == 'namespace'
        if self.sqlite:
            actions = list(sqlite_mount_actions(phase))
        else:
            actions = list(NAMESPACE_ACTIONS if namespace else payload_actions(phase))
        prefix = 'namespace-' if namespace else 'payload-' + phase + '-'
        if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
            raise ValueError('Mac storage payload worker differs from the frozen suite')
        code = ('import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.macos.macos_payload import main;'
                'raise SystemExit(main())')
        argv = [inputs.tools['python'], '-I', '-S', '-B', '-c', code, str(inputs.tools_archive)]
        journal = case.work / ('mounted-' + phase)
        mount = {'mountpoint': self.mountpoint, 'volume': self.volume['volume'], 'uuid': self.volume['uuid']}
        request = {'schema': 1, 'phase': phase, 'journal': str(journal), 'mount': mount}
        if self.sqlite:
            request['expected_profile'] = self.profile_identity
        else:
            request['inputs'] = str(self.payload_inputs)
        operation = case.operation('mounted-' + phase + '-worker', argv, case.work, self.environment, timeout_seconds=600,
                                   control_input=json_bytes(request))
        if operation['status'] != 'completed' or case.retained:
            case.check(prefix + actions[0], False, failure_reason='timeout')
        receipt = load_json(bounded_regular_file(operation['log'], 1024**2))
        claim = load_json(bounded_regular_file(journal / 'claim.json', 32768))
        process = operation['process']
        entries = receipt['actions']
        actual_ids = [entry['id'] for entry in entries]
        actual_mount = claim['mount']
        passed = receipt['status'] == 'PASS'
        if (receipt['status'] not in ('PASS', 'FAIL') or not entries or actual_ids != actions[:len(entries)]
                or (passed and actual_ids != actions)
                or [entry['status'] for entry in entries] != ['PASS'] * (len(entries) - 1) + [receipt['status']]
                or receipt['first_failure'] != (None if passed else actual_ids[-1])
                or receipt['claim_sha256'] != hashlib.sha256(json_bytes(claim)).hexdigest()
                or claim['uid'] != self.identity.uid or claim['gid'] != os.getgid() or claim['pid'] != process['pid']
                or claim['signature'] != process['signature'] or claim['signature_tz'] != 'UTC' or process['signature_tz'] != 'UTC'
                or claim['phase'] != phase or claim['actions'] != actions or receipt['mount'] != actual_mount
                or actual_mount['readonly'] is not False or actual_mount['source'] != '/dev/' + mount['volume']
                or actual_mount['mountpoint'] != mount['mountpoint'] or actual_mount['volume_uuid'] != mount['uuid']):
            raise ValueError('Mac storage payload receipt does not identify its original worker and volume')
        case.add_evidence('mounted-' + phase + '-claim', claim)
        case.add_evidence('mounted-' + phase + '-receipt', receipt)
        for entry in entries:
            case.check(prefix + entry['id'], entry['status'] == 'PASS')
        if self.sqlite:
            profile = receipt['profile_identity']
            if (claim['expected_profile'] != self.profile_identity or not isinstance(profile, dict)
                    or (self.profile_identity is not None and profile != self.profile_identity)):
                raise ValueError('Mac SQLite receipt changed its original profile identity')
            self.profile_identity = profile
        after = self.observe('after-payload-' + phase)
        case.check(prefix + 'source-chain-stable', passed and operation['exit'] == 0 and after == self.volume)

    def cleanup(self):
        if self.case.retained:
            return {'clean': False, 'problem': 'retained-command'}
        if not self.detached('native-final', cleanup=True):
            if self.volume is None or self.open_phase is None or self.observe('owned-mounted', cleanup=True) != self.volume:
                return {'clean': False, 'problem': 'native Mac storage ownership unresolved'}
            result = self.frontend.cleanup_close(self.open_phase)
            if (not storage_original_command_terminal(result) or not self.detached('cleanup-detached', cleanup=True)
                    or self.helper and result['response'].get('ok') is not True):
                return {'clean': False, 'problem': 'native Mac storage release unresolved'}
        result = cleanup_private_trees(self.case)
        return result | {'inventory_restored': True}

    def bind_created_image(self):
        case = self.case
        self.source_identity = image_identity(self.source, self.identity.uid)
        case.check('created-source-owned', self.source_unchanged())
        encryption = self.native('native-image-encryption', [HDIUTIL, 'isencrypted', '-plist', str(self.source)])
        case.check('created-backend-match', disk_image_encryption(encryption) and self.detached('created-detached'))

    def observe_open(self, phase):
        case = self.case
        opening = 'open-' + phase
        self.open_phase = phase
        self.volume = self.observe(opening + '-volume')
        logical_bytes = case.recipe['parameters']['profile']['logical_image_bytes']
        carrier = native_plist(self.native(opening + '-geometry', [DISKUTIL, 'info', '-plist', self.volume['carrier']]))
        case.check(opening + '-source-chain-match', carrier.get('DeviceNode') == self.volume['carrier']
                   and carrier.get('TotalSize') == logical_bytes
                   and (self.original_volume_uuid is None or self.volume['uuid'] == self.original_volume_uuid))
        self.original_volume_uuid = self.volume['uuid']
        case.check(opening + '-mount-identity-match', self.observe(opening + '-matched') == self.volume)
        permissions = mount_permissions(self.mountpoint, self.volume['volume'])
        case.add_evidence(opening + '-login-permissions', permissions)
        case.check(opening + '-caller-match', permissions['login_uid'] == self.identity.uid and permissions['login_gid'] == os.getgid())
        case.check(opening + '-writable', all(permissions[name] for name in ('readable', 'writable', 'searchable')))

    def observe_close(self, phase):
        closing = 'close-' + phase
        self.case.check(closing + '-native-resources-released', self.detached(closing + '-released'))
        self.volume = self.open_phase = None

    def exercise(self):
        case = self.case
        if self.helper:
            self.frontend.capabilities()
        secret = secrets.token_urlsafe(32).encode('ascii')
        self.frontend.command('create', str(self.source), self.mountpoint, secret)
        self.bind_created_image()
        for phase in ('write', 'append', 'verify'):
            self.frontend.command('open-' + phase, str(self.source), self.mountpoint, secret)
            self.observe_open(phase)
            self.payload(phase)
            if phase == 'write' and not self.sqlite:
                self.payload('namespace')
            closing = 'close-' + phase
            result = self.frontend.command(closing, str(self.source), self.mountpoint)
            case.check(closing + '-original-processes-terminal', storage_original_command_terminal(result))
            self.observe_close(phase)
        case.check('source-identity-stable', self.source_unchanged())
        observed = installed_package_unchanged(self.state)
        case.add_evidence('installed-source-final', observed)
        case.check('installed-source-unchanged', observed.get('bytes_match') is True and observed.get('admin_owned') is True)

    def run(self):
        case = self.case
        self.prepare()
        try:
            self.exercise()
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('mac-storage-error', {'problem': str(error)[:256]})
            case.check(case.recipe['assertions'][len(case.steps)]['id'], None)
        finally:
            try:
                cleaned = self.cleanup()
            except (OSError, ValueError, TypeError, KeyError) as error:
                cleaned = {'clean': False, 'error_type': type(error).__name__}
            case.add_evidence('mac-storage-cleanup', cleaned)
            case.cleanup = 'clean' if cleaned['clean'] else 'retained'
            if not cleaned['clean'] and not case.retained:
                case.retained.append({'kind': 'macos-test-image', 'operation': str(self.source), 'reason': 'protocol'})
        case.check('native-inventory-restored', cleaned.get('inventory_restored') is True)
        case.check('cleanup-complete', cleaned['clean'])


def macos_storage_smoke(case, inputs, identity, state, archive, owner):
    if case.recipe['id'] not in {'S03', 'S04', 'R01'}:
        raise ValueError('Mac native storage requires an assigned default-image case')
    expected = storage_case_recipe('macos', case.recipe['id'])
    if (case.recipe != expected or case.planned['key'] != expected['key'] or case.status != 'PASS' or case.retained
            or identity.host_id != 'macos' or identity.system != 'Darwin' or platform.system() != 'Darwin'
            or not 0 < os.getuid() == os.geteuid() == identity.uid):
        raise ValueError('Mac native storage requires its assigned installed frontend and login user')
    case.guard()
    MacStorageLifecycle(case, inputs, identity, state, owner, archive).run()
