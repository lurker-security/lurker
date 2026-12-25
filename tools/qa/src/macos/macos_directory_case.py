"""Run M03 on private macFUSE-backed gocryptfs and CryFS directories."""

import os
from pathlib import Path
import stat
import time

from lurker_lab.common.macos import FUSE_T_HELPER
from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion, key_for
from .macos_backing import DRIVERS, IMAGE_BYTES, MOUNT_TYPES, backing_file, exact_transport, macos_ufs2_capabilities
from .macos_directory_payload import SIDECAR
from .macos_guardian_evidence import GUARDIAN_PREFIX, filesystem_tool, mount_record
from .macos_image_case import HDIUTIL, MacImageLifecycle, admit_image_case
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.storage_inventory import case_sessions
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'macos-directory-backing'
ROUTES = {'gocryptfs': 'ext4', 'cryfs': 'exfat'}
BACKINGS = ROUTES | {'cryptomator': 'exfat'}


def macos_directory_fixture(backend, identifier, operation, *, filesystem=None):
    if backend not in BACKINGS or filesystem is not None and filesystem not in DRIVERS:
        raise ValueError('Mac directory fixture requires an assigned engine and backing driver')
    filesystem = filesystem or BACKINGS[backend]
    checks = [assertion(name) for name in ('installed-artifact-match', 'pinned-inputs-match', 'directory-drivers-ready',
                                         'native-inventory-readable', 'raw-backing-identified', 'local-macfuse-backing')]
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('ciphertext-directory-owned')))
    return {'schema': 1, 'key': f'macos/{identifier}/{backend}/{filesystem}/backing/file-backed-dir/login-user/cli/passphrase/none/default',
            'host': 'macos', 'id': identifier, 'suite': 'storage', 'operation': operation, 'artifact_kind': 'installed',
            'timeout_seconds': 900, 'requires': [key_for('macos', 'B05')], 'fixture': 'private-files',
            'privilege': 'login-user', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend, 'filesystem': filesystem, 'volume_encrypted': False,
                           'inputs': storage_sources()}, 'assertions': checks}


def macos_directory_recipe(backend):
    if backend not in ROUTES:
        raise ValueError('M03 requires its gocryptfs or CryFS backing route')
    recipe = macos_directory_fixture(backend, 'M03', OPERATION)
    checks = recipe['assertions']
    for label in ('open', 'reopen'):
        checks.extend((assertion(label + '-terminal-protocol'), assertion(label + '-exit', 0),
                       assertion(label + '-local-fskit'), assertion(label + '-payload-matches'),
                       assertion(label + '-volume-before-close'), assertion(label + '-close-exit', 0),
                       assertion(label + '-plain-mount-released')))
    checks.extend((assertion('backing-driver-retired'), assertion('cleanup-complete')))
    return recipe


class MacDirectoryLifecycle(MacImageLifecycle):
    def __init__(self, case, inputs, state, backend, archive):
        super().__init__(case, inputs, state, backend)
        self.filesystem = case.recipe['parameters']['filesystem']
        self.source = self.source.with_name('backing.cdr')
        self.backing = self.source.with_name('backing')
        self.vault = self.backing / 'vault'
        self.launch = None
        self.backing_mount = None
        self.mount_before = None
        self.initial_sidecar = None
        self.payload_inputs = prepare_storage_case_inputs(case, archive)
        try:
            name = DRIVERS[self.filesystem]
            if self.filesystem == 'exfat':
                self.driver = filesystem_tool(state['installed'], name)
            else:
                self.driver = dict(zip(('path', 'sha256'), administrator_file(GUARDIAN_PREFIX.parent / name)))
            name = 'fuse-t'
            helper = dict(zip(('path', 'sha256'), administrator_file(FUSE_T_HELPER)))
            if not os.access(helper['path'], os.X_OK):
                raise ValueError('The installed FUSE-T helper is not executable')
            self.formatter = HDIUTIL
            if self.filesystem == 'ext4':
                name = 'mkfs.ext4'
                self.formatter = str(next(path.resolve(strict=True) for path in (
                    Path('/opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext4'), Path('/usr/local/opt/e2fsprogs/sbin/mkfs.ext4'))
                    if path.is_file() and os.access(path, os.X_OK)))
            elif self.filesystem == 'ufs2':
                name = 'ufs2tool'
                self.formatter, _ = administrator_file(GUARDIAN_PREFIX.parent / name)
                name = DRIVERS[self.filesystem]
                capabilities = load_json(self.native('ufs2-backing-capabilities', [self.driver['path'], '--lurker-capabilities']))
                if not macos_ufs2_capabilities(capabilities):
                    raise ValueError('trusted UFS2 driver lacks the native write and directory protocols')
                case.add_evidence('ufs2-backing-capabilities', capabilities)
        except (OSError, StopIteration, ValueError) as error:
            if case.retained:
                case.check('directory-drivers-ready', False)
            case.block('setup', {'capability': 'host-native-directory-backing', 'unavailable': [name],
                                 'problem': str(error) or 'Formatter not found'})
        case.add_evidence('directory-drivers', {'backing': self.driver, 'fuse-t': helper,
                                              'formatter': {'path': self.formatter, 'sha256': sha256_file(self.formatter)}})
        case.check('directory-drivers-ready', True)

    def controlled_worker(self, module, label, request):
        archive = self.inputs.tools_archive
        if archive is None or sha256_file(archive) != self.inputs.tools_sha256:
            raise ValueError('Mac directory worker differs from the frozen suite archive')
        program = ('import sys;sys.path.insert(0,sys.argv.pop(1));'
                   'from lurker_lab.suites.macos.' + module + ' import main;raise SystemExit(main())')
        argv = [self.inputs.tools['python'], '-I', '-S', '-B', '-c', program, str(archive)]
        value = self.case.operation(label, argv, self.case.work, self.environment, timeout_seconds=120,
                                    control_input=json_bytes(request))
        with Path(value['log']).open('rb') as stream:
            packet = stream.read(1024**2 + 1)
        observed = load_json(packet) if packet and len(packet) <= 1024**2 else {}
        self.case.add_evidence(label + '-observation', observed)
        return value, observed

    def mounts(self, label, *, cleanup=False):
        return self.native(label + '-mounts', ['/sbin/mount'], cleanup=cleanup).decode('utf-8')

    def format_backing(self):
        if self.filesystem == 'ext4':
            with self.source.open('xb') as image:
                image.truncate(IMAGE_BYTES)
                os.fchmod(image.fileno(), 0o600)
            seed = self.source.with_name('empty-ext4-root')
            seed.mkdir(mode=0o700)
            argv = [self.formatter, '-q', '-F', '-d', str(seed), '-E', f'root_owner={os.getuid()}:{os.getgid()}', str(self.source)]
            self.native('format-back', argv)
        elif self.filesystem == 'ufs2':
            with self.source.open('xb') as image:
                os.fchmod(image.fileno(), 0o600)
                original = os.fstat(image.fileno())
            self.native('format-back', [self.formatter, 'newfs', '-O', '2', '-b', '32768', '-f', '4096',
                                        '-s', str(IMAGE_BYTES // 512), str(self.source)])
            if not os.path.samestat(original, self.source.lstat()):
                raise ValueError('UFS2 formatter replaced its original private file')
            self.native('assign-backing-owner', [self.driver['path'], '--initialize-owner',
                                                 f'{os.getuid()}:{os.getgid()}', str(self.source)])
            if not os.path.samestat(original, self.source.lstat()):
                raise ValueError('UFS2 owner initialization replaced its original private file')
        else:
            seed = self.source.with_name('exfat-seed.dmg')
            self.native('format-back', [HDIUTIL, 'create', '-size', '64m', '-layout', 'NONE', '-fs', 'ExFAT',
                                        '-volname', 'LURKER', '-type', 'UDIF', str(seed)])
            self.native('export-back', [HDIUTIL, 'convert', str(seed), '-format', 'UDTO', '-o', str(self.source)])
            info = self.source.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise ValueError('exFAT exporter did not create an owned regular file')
            self.source.chmod(0o600)
        return backing_file(self.source, self.filesystem)

    def ensure_backing(self, table):
        mount = self.probe.read_mount(str(self.backing))
        if (self.launch is None or backing_file(self.source, self.filesystem) != self.launch['source']
                or mount_record(table, str(self.backing)) != self.launch['mount'] or mount['root']['device'] != self.launch['device']
                or mount != self.backing_mount or mount['filesystem'] not in MOUNT_TYPES[self.filesystem]
                or mount['readonly'] is not False
                or process_identity(self.launch['child']['pid'], 'UTC') != self.launch['child']['signature']):
            raise ValueError('private macFUSE backing no longer matches its original native ownership')
        return mount

    def observe(self, label, *, cleanup=False):
        table = self.mounts(label, cleanup=cleanup)
        backing = self.ensure_backing(table)
        mount = self.probe.read_mount(self.mountpoint)
        vault = self.vault.lstat()
        if (not exact_transport(mount_record(table, self.mountpoint), 'fuse-t', 'local', 'fskit')
                or mount['filesystem'] != 'fuse-t' or mount['readonly'] is not False
                or mount['root']['device'] == backing['root']['device'] or not stat.S_ISDIR(vault.st_mode)
                or (vault.st_dev, vault.st_ino) != self.vault_identity):
            raise ValueError('installed directory vault did not preserve the backing or local FSKit identity')
        self.case.add_evidence(label + '-native-mount', {'plain': mount, 'ciphertext_backing': backing})
        return mount

    def session_released(self):
        return not case_sessions(self.vault, self.mountpoint)

    def retire_backing(self, label, *, cleanup=False):
        table = self.mounts(label + '-before', cleanup=cleanup)
        if mount_record(table, self.mountpoint) is not None or not self.session_released():
            raise ValueError('native backing close requires the plaintext mount to be closed and the session removed')
        if mount_record(table, str(self.backing)) is not None:
            self.ensure_backing(table)
            self.native(label + '-unmount', ['/sbin/umount', str(self.backing)], cleanup=cleanup)
        if self.launch is not None:
            until = time.monotonic() + 15
            child = self.launch['child']
            while process_identity(child['pid'], 'UTC') == child['signature'] and time.monotonic() < until:
                time.sleep(0.2)
            if process_identity(child['pid'], 'UTC') == child['signature']:
                raise ValueError('native macFUSE backing driver remains live after ordinary unmount')
        elif (self.case.work / 'backing-driver/intent.json').exists():
            raise ValueError('native macFUSE backing driver ownership is unresolved')
        return (self.inventory(label + '-disk-state', cleanup=cleanup) == self.before
                and sorted(self.mounts(label + '-after', cleanup=cleanup).splitlines()) == self.mount_before)

    def cleanup(self):
        try:
            if self.case.retained:
                return {'clean': False, 'problem': 'retained-command'}
            if self.mount_before is not None:
                table = self.mounts('directory-cleanup', cleanup=True)
                if mount_record(table, self.mountpoint) is not None:
                    if self.volume is None or self.observe('reconcile', cleanup=True) != self.volume:
                        return {'clean': False, 'problem': 'plaintext FSKit ownership unresolved'}
                    self.native('close-owned-vault', self.close_arguments(), cleanup=True)
                if not self.retire_backing('directory-cleanup-retire', cleanup=True):
                    return {'clean': False, 'problem': 'native backing release unresolved'}
                if self.launch is not None and 'resources' in vars(self.case):
                    self.case.resources.closed_supervisors.add(self.case.work / 'backing-driver')
            return cleanup_private_trees(self.case)
        except (OSError, ValueError, TypeError, KeyError) as error:
            return {'clean': False, 'problem': str(error)}

    def create_backed_vault(self, passphrase):
        case = self.case
        self.mount_before = sorted(self.mounts('directory-before').splitlines())
        self.compiled, self.probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        source = self.format_backing()
        case.add_evidence('raw-backing', source)
        case.check('raw-backing-identified', True)
        self.backing.mkdir(mode=0o700)
        request = {'filesystem': self.filesystem, 'image': str(self.source), 'mount': str(self.backing),
                   'journal': str(case.work / 'backing-driver'), 'driver': self.driver}
        operation, ready = self.controlled_worker('macos_backing', 'start-backing', request)
        if (operation['exit'] == 0 and ready.get('ready') is True and ready['source'] == source
                and ready.get('driver') == self.driver['path']):
            self.launch = ready
            self.backing_mount = self.probe.read_mount(str(self.backing))
            self.ensure_backing(self.mounts('backing-opened'))
        case.check('local-macfuse-backing', self.launch is not None)
        self.terminal('create', 'create', [str(self.vault)], passphrase)
        vault = self.vault.lstat()
        case.check('ciphertext-directory-owned', stat.S_ISDIR(vault.st_mode) and vault.st_uid == os.getuid()
                   and vault.st_dev == self.launch['device'])
        self.vault_identity = (vault.st_dev, vault.st_ino)
        Path(self.mountpoint).mkdir(mode=0o700)

    def exercise(self, passphrase):
        case = self.case
        self.create_backed_vault(passphrase)
        for label, phase in (('open', 'write'), ('reopen', 'reopen')):
            self.terminal(label, 'mount', [str(self.vault), self.mountpoint], passphrase)
            self.volume = self.observe(label + '-mounted')
            case.check(label + '-local-fskit', True)
            case.check(label + '-payload-matches', self.verify_payload(label, phase))
            self.close(label + '-close', label + '-volume-before-close')
            case.check(label + '-plain-mount-released', mount_record(self.mounts(label + '-released'), self.mountpoint) is None
                       and self.session_released())
            self.volume = None
        case.check('backing-driver-retired', self.retire_backing('directory-retire'))

    def verify_payload(self, label, phase):
        request = {'backend': self.backend, 'phase': phase, 'compiled': self.compiled, 'mount': self.volume,
                   'inputs': str(self.payload_inputs), 'journal': str(self.case.work / ('mounted-' + label))}
        operation, observed = self.controlled_worker('macos_directory_payload', label + '-payload', request)
        if (operation['exit'] != 0 or self.case.retained or observed.get('status') != 'PASS'
                or any(observed.get(name) != request[name] for name in ('backend', 'phase', 'mount'))
                or observed.get('files') != {name: record['sha256'] for name, record in storage_sources().items()}):
            return False
        if self.backend == 'cryfs':
            return observed.get('permissions', {}).get('mode') == 0o750
        sidecar = observed.get('appledouble', {})
        if sidecar.get('name') != SIDECAR:
            return False
        if phase == 'write':
            self.initial_sidecar = sidecar
            return observed.get('namespace_actions') == list(NAMESPACE_ACTIONS)
        return sidecar == self.initial_sidecar


def macos_directory_case(case, inputs, identity, state, archive):
    backend = case.recipe['parameters']['backend']
    admit_image_case(case, identity, macos_directory_recipe(backend))
    MacDirectoryLifecycle(case, inputs, state, backend, archive).run()
