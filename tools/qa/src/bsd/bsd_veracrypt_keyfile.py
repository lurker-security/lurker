"""Exercise native BSD VeraCrypt keyfiles on one private regular image."""

import hashlib
import os
from pathlib import Path
import platform
import stat
import tempfile
from lurker_lab.common.scratch import scratch_root

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from .bsd_veracrypt_evidence import bsd_veracrypt_mount, native_session_listing, owned_native_session
from .bsd_veracrypt_filesystem import native_veracrypt_filesystem
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.interfaces.credential_smoke import keyfile_snapshot
from lurker_lab.suites.freebsd.freebsd_state import storage_restored
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_keyfile_regression import keyfile_arguments, prepare_binary_keyfiles
from lurker_lab.suites.storage.storage_source_digest import storage_fixture_image_hash


OPERATION = 'bsd-veracrypt-keyfile'
ROUTES = {'freebsd': ('FreeBSD', 'ufs2'), 'openbsd': ('OpenBSD', 'ufs2'), 'dragonflybsd': ('DragonFly', 'hammer2')}
PAYLOAD = b'Lurker R08 native VeraCrypt keyfile proof.\n'


def bsd_veracrypt_keyfile_recipe(host):
    if host not in ROUTES:
        raise ValueError('Native VeraCrypt keyfile requires an assigned BSD route')
    _, filesystem = ROUTES[host]
    checks = [assertion(label) for label in ('installed-artifact-match', 'native-inventory-readable',
                                              'session-baseline-readable', 'binary-keyfiles-private')]
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0),
                   assertion('created-source-owned'), assertion('create-left-no-attachment')))
    for label in ('open', 'reopen'):
        checks.extend((assertion(label + '-terminal-protocol'), assertion(label + '-exit', 0),
                       assertion(label + '-native-filesystem-match'), assertion(label + '-payload-match'),
                       assertion(label + '-volume-before-close'), assertion(label + '-close-exit', 0),
                       assertion(label + '-released')))
        if label == 'open':
            checks.extend(assertion(name) for name in ('changed-keyfile-terminal-protocol', 'changed-keyfile-refused',
                                                        'changed-keyfile-no-session', 'changed-keyfile-ciphertext-stable'))
    checks.extend(assertion(name) for name in ('source-identity-stable', 'binary-keyfiles-unchanged', 'cleanup-complete'))
    refusal = 'VeraCrypt authentication failed.' if host == 'dragonflybsd' else 'Incorrect keyfile(s).'
    return {'schema': 1, 'key': f'{host}/R08/veracrypt/{filesystem}/inner/file/mixed/cli/keyfile/aes/default',
            'id': 'R08', 'host': host, 'operation': OPERATION, 'suite': 'regression', 'artifact_kind': 'installed',
            'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')], 'fixture': 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': 'veracrypt', 'filesystem': filesystem, 'size_gb': '0.5',
                           'private_diagnostics': {'changed-keyfile': {'no-key': refusal}}}, 'assertions': checks}


class BSDVeraCryptKeyfile:
    payload_bytes = PAYLOAD
    payload_name = 'r08-proof.bin'
    image_bytes = 512 * 1024**2
    dragonfly_filesystem = None
    freebsd_filesystem = None
    openbsd_filesystem = None

    def __init__(self, case, inputs, identity, state, owner, *, after_reboot=False):
        self.case, self.inputs, self.identity, self.owner = case, inputs, identity, owner
        self.after_reboot = after_reboot
        self.confirmed_handoff = after_reboot
        self.binary = installed_candidate(case, state, after_reboot=after_reboot)
        self.environment = private_environment(case, inputs, after_reboot=after_reboot)
        self.sudo = [administrator_file(identity.sudo)[0], '-n', '--']
        self.source = case.work / 'payload' / 'image'
        self.original = None
        self.volume = None

    def native(self, label, argv, *, cleanup=False, control_input=None):
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        result = operation(label, argv, self.case.work, self.environment, timeout_seconds=60, control_input=control_input)
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise ValueError('The original native VeraCrypt observation did not complete')
        with Path(result['log']).open('rb') as file:
            data = file.read(1024**2 + 1)
        if len(data) > 1024**2:
            raise ValueError('Native VeraCrypt observation exceeded its byte limit')
        return data

    def sessions(self, label, *, cleanup=False):
        return native_session_listing(self.native(label, [self.binary, 'session', '--json', '--color=never'], cleanup=cleanup))

    def inventory(self, label, *, cleanup=False):
        _, value = capture_storage(self.case, self.inputs, self.identity, self.environment, label, cleanup=cleanup)
        return value

    def released(self, label, *, cleanup=False):
        current = self.inventory(label + '-inventory', cleanup=cleanup)
        same = storage_restored(self.before, current) if self.identity.system == 'FreeBSD' else current == self.before
        return same and self.sessions(label + '-sessions', cleanup=cleanup) == self.baseline

    def source_record(self, *, links=1):
        value = storage_source_record(self.source.lstat())
        if (value['uid'] != self.identity.uid or value['gid'] != os.getgid() or value['mode'] != 0o100600
                or value['links'] != links or value['bytes'] != self.image_bytes):
            raise ValueError('The original VeraCrypt image is no longer a private regular file')
        return value

    def image_hash(self):
        descriptor = open_mount_directory(str(self.source.parent))
        try:
            return storage_fixture_image_hash(descriptor, self.original)
        finally:
            os.close(descriptor)

    def mounted_session(self, label, *, cleanup=False, alias=None):
        links = 1 if alias is None else 2
        current_source = self.source_record(links=links)
        expected_source = self.original
        if alias is not None and expected_source is not None:
            expected_source = expected_source | {'links': links}
        if (expected_source is None or current_source != expected_source
                or alias is not None and storage_source_record(alias.lstat()) != current_source):
            raise ValueError('The original VeraCrypt source changed')
        current = self.inventory(label + '-inventory', cleanup=cleanup)
        volume = bsd_veracrypt_mount(self.identity.system, self.before, current, self.mountpoint,
                                     dragonfly_filesystem=self.dragonfly_filesystem, freebsd_filesystem=self.freebsd_filesystem,
                                     openbsd_filesystem=self.openbsd_filesystem)
        listing = self.sessions(label + '-sessions', cleanup=cleanup)
        return volume, listing

    def observe(self, label, *, cleanup=False, alias=None):
        volume, listing = self.mounted_session(label, cleanup=cleanup, alias=alias)
        if not owned_native_session(self.baseline, listing, self.source, self.mountpoint):
            raise ValueError('The installed session does not bind the original image and native mount')
        return volume

    def payload(self, volume, *, write):
        descriptor = open_mount_directory(self.mountpoint)
        try:
            root = os.fstat(descriptor)
            device = os.stat(volume['source'].removesuffix('@DATA'))
            if (root.st_uid != self.identity.uid or root.st_dev == self.leaf['device']
                    or not (stat.S_ISBLK(device.st_mode) or stat.S_ISCHR(device.st_mode))
                    or device.st_uid != 0 or self.identity.system != 'DragonFly' and root.st_dev != device.st_rdev
                    or os.fstatvfs(descriptor).f_flag & os.ST_RDONLY):
                raise ValueError('The held login-user mount does not match its native provider')
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL if write else os.O_RDONLY
            file_descriptor = os.open(self.payload_name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=descriptor)
            with os.fdopen(file_descriptor, 'wb' if write else 'rb') as file:
                info = os.fstat(file.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_dev != root.st_dev or info.st_uid != self.identity.uid
                        or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                    raise ValueError('VeraCrypt payload does not belong to the held private mount')
                if write:
                    file.write(self.payload_bytes)
                    file.flush()
                    os.fsync(file.fileno())
                    return hashlib.sha256(self.payload_bytes).hexdigest()
                return hashlib.sha256(file.read(len(self.payload_bytes) + 1)).hexdigest()
        finally:
            os.close(descriptor)

    def keyfile_command(self, label, action, keyfile, *, cipher='aes'):
        if action == 'create':
            command = ['create', '--method', 'veracrypt', '--cipher', cipher, str(self.source), '--size=512MiB']
        else:
            backend = 'veracrypt'
            command = ['mount', '--method', backend, str(self.source), self.mountpoint]
        argv = keyfile_arguments([*self.sudo, self.binary, *command], self.case, action, keyfile)
        result = self.case.private_operation(label, argv, self.case.work, self.environment, self.inputs, timeout_seconds=300)
        terminal_check(self.case, label + '-terminal-protocol', result)
        return result

    def close_argv(self):
        return [*self.sudo, self.binary, 'unmount', '--method', 'veracrypt', self.mountpoint]

    def exercise(self):
        case = self.case
        paths, keys = prepare_binary_keyfiles(case)
        created = self.keyfile_command('create', 'create', (paths['original.bin'], keys['original.bin']))
        case.check('create-exit', created['exit'])
        self.original = self.source_record()
        case.check('created-source-owned', True)
        case.check('create-left-no-attachment', self.released('created'))
        filesystem_id = None
        for label, action in (('open', 'open-write'), ('reopen', 'open-verify')):
            result = self.keyfile_command(label, action, (paths['clone.bin'], keys['clone.bin']))
            case.check(label + '-exit', result['exit'])
            self.volume = self.observe(label + '-mounted')
            filesystem = native_veracrypt_filesystem(self, label + '-filesystem', self.volume)
            case.add_evidence(label + '-native-filesystem', filesystem)
            case.check(label + '-native-filesystem-match', filesystem['filesystem'] == case.recipe['parameters']['filesystem']
                       and (filesystem_id is None or filesystem == filesystem_id))
            filesystem_id = filesystem
            digest = self.payload(self.volume, write=label == 'open')
            case.check(label + '-payload-match', digest == hashlib.sha256(PAYLOAD).hexdigest())
            case.check(label + '-volume-before-close', self.observe(label + '-before-close') == self.volume)
            case.command(label + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(label + '-released', self.released(label + '-closed'))
            self.volume = None
            if label == 'open':
                original_hash = self.image_hash()
                result = self.keyfile_command('changed-keyfile', 'changed-keyfile', (paths['changed.bin'], keys['changed.bin']))
                case.check('changed-keyfile-refused', type(result['exit']) is int and result['exit'] > 0
                           and result['diagnostics'].get('no-key') is True)
                case.check('changed-keyfile-no-session', self.released('changed-keyfile-closed'))
                case.check('changed-keyfile-ciphertext-stable', self.image_hash() == original_hash)
        case.check('source-identity-stable', self.source_record() == self.original)
        case.check('binary-keyfiles-unchanged', {name: keyfile_snapshot(path) for name, path in paths.items()} == keys)

    def cleanup(self):
        if self.case.retained:
            return {'clean': False, 'problem': 'retained-command'}
        if not self.released('final', cleanup=True):
            if self.volume is None or self.observe('cleanup-owned', cleanup=True) != self.volume:
                return {'clean': False, 'problem': 'native VeraCrypt ownership unresolved'}
            self.native('close-owned', self.close_argv(), cleanup=True)
            if not self.released('cleanup-closed', cleanup=True):
                return {'clean': False, 'problem': 'native VeraCrypt release unresolved'}
        mountpoint = Path(self.mountpoint)
        if mount_root_metadata(mountpoint.lstat()) != self.leaf:
            return {'clean': False, 'problem': 'original mountpoint identity changed'}
        mountpoint.rmdir()
        mountpoint.parent.rmdir()
        names = ('payload', 'home', 'tmp', 'reboot-home', 'reboot-tmp') if self.after_reboot else ('payload', 'home', 'tmp')
        return cleanup_private_trees(self.case, names)

    def record_cleanup(self):
        case = self.case
        try:
            clean = self.cleanup()
        except (OSError, ValueError, TypeError, KeyError) as error:
            clean = {'clean': False, 'error_type': type(error).__name__}
        case.add_evidence('native-veracrypt-cleanup', clean)
        case.cleanup = 'clean' if clean['clean'] else 'retained'
        if not clean['clean'] and not case.retained:
            case.retained.append({'kind': 'bsd-veracrypt-test-image', 'operation': str(self.source), 'reason': 'protocol'})
        return clean['clean']

    def run(self):
        case = self.case
        self.before = self.inventory('storage-before')
        if self.before.get('valid') is not True and not case.retained:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', self.before.get('valid') is True)
        self.baseline = self.sessions('sessions-before')
        case.check('session-baseline-readable', True)
        # BSD statfs and FUSE paths have short native bounds. The image stays in case work.
        parent = Path(tempfile.mkdtemp(prefix='lurker-' + case.recipe['id'].lower() + '-', dir=scratch_root()))
        mountpoint = parent / 'mnt'
        mountpoint.mkdir(mode=0o700)
        self.mountpoint = str(mountpoint)
        self.leaf = mount_root_metadata(mountpoint.lstat())
        case.cleanup = 'unknown'
        try:
            self.exercise()
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('native-veracrypt-error', {'error_type': type(error).__name__})
            case.check(case.recipe['assertions'][len(case.steps)]['id'], None)
        finally:
            clean = self.record_cleanup()
        case.check('cleanup-complete', clean)


def admit_bsd_veracrypt_case(case, identity, owner, expected, *, confirmed_handoff=False):
    if (case.recipe != expected or case.planned['key'] != expected['key'] or case.retained or case.status != 'PASS'
            or identity.system != ROUTES[identity.host_id][0] or identity.system != platform.system()
            or not 0 < os.getuid() == os.geteuid() == identity.uid or identity.sudo != '/usr/local/bin/sudo'
            or not isinstance(owner, dict) or owner.get('host_id') != identity.host_id or owner.get('uid') != identity.uid
            or (owner.get('boot') != identity.boot) != confirmed_handoff or owner.get('machine') != identity.machine
            or confirmed_handoff and case.recipe['id'] != 'V10'):
        raise ValueError('Native VeraCrypt requires its assigned login and original package case')
    case.guard()


def bsd_veracrypt_keyfile_case(case, inputs, identity, state, owner):
    admit_bsd_veracrypt_case(case, identity, owner, bsd_veracrypt_keyfile_recipe(identity.host_id))
    BSDVeraCryptKeyfile(case, inputs, identity, state, owner).run()
