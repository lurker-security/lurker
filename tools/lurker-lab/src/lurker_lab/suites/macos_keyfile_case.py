"""Run the shared Mac's regular-file VeraCrypt keyfile case."""

import hashlib
import os
from pathlib import Path
import stat

from .age_passphrase import terminal_check
from .catalog import assertion, key_for
from .credential_smoke import keyfile_snapshot
from .file_objects import identity as file_identity
from .macos_guardian_evidence import mount_record
from .macos_image_case import DISKUTIL, MacImageLifecycle, admit_image_case, held_image_mount, image_identity
from .macos_veracrypt_evidence import mounted_dos_volume, veracrypt_listing
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.pkg_inputs import administrator_file
from .storage_source_digest import VERACRYPT_FILE_BYTES
from .storage_keyfile_regression import keyfile_arguments, prepare_binary_keyfiles


OPERATION = 'macos-veracrypt-keyfile'
ENGINE = 'Contents/Helpers/lurker-veracrypt'
PAYLOAD = b'Lurker R08 VeraCrypt keyfile proof.\n'


def macos_keyfile_recipe(negative=False):
    if type(negative) is not bool:
        raise ValueError('Mac VeraCrypt keyfile requires a Boolean variant')
    variant = 'changed-keyfile' if negative else 'happy-only'
    checks = [assertion(label) for label in ('installed-artifact-match', 'native-inventory-readable',
                                              'engine-baseline-readable', 'binary-keyfiles-private')]
    for label in ('create', 'open', 'reopen'):
        checks.extend((assertion(label + '-terminal-protocol'), assertion(label + '-exit', 0)))
        if label == 'create':
            checks += [assertion('private-vault-created'), assertion('create-left-no-attachment')]
        else:
            checks += [assertion(label + '-native-exfat-identified'), assertion(label + '-payload-match'),
                       assertion(label + '-volume-before-close'), assertion(label + '-close-exit', 0),
                       assertion(label + '-detached')]
            if label == 'open' and negative:
                checks.extend(assertion(name) for name in ('changed-keyfile-terminal-protocol', 'changed-keyfile-refused',
                                                           'changed-keyfile-no-mount', 'changed-keyfile-ciphertext-stable'))
    checks += [assertion('binary-keyfiles-unchanged'), assertion('ciphertext-identity-stable'), assertion('cleanup-complete')]
    return {'schema': 1, 'key': f'macos/R08/veracrypt/exfat/inner/file/login-user/cli/keyfile/aes/{variant}',
            'host': 'macos', 'id': 'R08', 'suite': 'regression', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 900, 'requires': [key_for('macos', 'B05')],
            'fixture': 'private-files', 'privilege': 'login-user', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': 'veracrypt', 'filesystem': 'exfat', 'size_gb': '0.5', 'image_mib': 512,
                           'volume_encrypted': False, 'negative': negative,
                           'private_diagnostics': {'changed-keyfile': {'no-key': 'Incorrect keyfile(s).'}} if negative else {}},
            'assertions': checks}


def exfat_payload(mountpoint, device, *, write):
    with held_image_mount(mountpoint, device) as (directory, filesystem):
        if os.fstatvfs(directory).f_flag & os.ST_RDONLY:
            raise ValueError('The original exFAT mount is read-only')
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL if write else os.O_RDONLY
        descriptor = os.open('r08-proof.bin', flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
        with os.fdopen(descriptor, 'wb' if write else 'rb') as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_dev != filesystem or info.st_nlink != 1:
                raise ValueError('The test file does not belong to the admitted exFAT mount')
            if write:
                file.write(PAYLOAD)
                file.flush()
                os.fsync(file.fileno())
                data = PAYLOAD
            else:
                data = file.read(len(PAYLOAD) + 1)
            return hashlib.sha256(data).hexdigest()


class MacVeraCryptKeyfile(MacImageLifecycle):
    include_volume_uuid = False
    dos_filesystem = 'exfat'

    def __init__(self, case, inputs, state):
        super().__init__(case, inputs, state, 'veracrypt')
        self.source = self.source.with_name('vault.hc')
        self.engine = Path(self.binary).parents[2] / ENGINE
        self.engine_sha256 = state['installed']['files'][ENGINE]['sha256']
        self.baseline = None

    def listing(self, label, *, cleanup=False, profile_source=None, allow_empty_mount=False):
        path, _ = administrator_file(self.engine, self.engine_sha256)
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        argv = [path, '-t', '--list', '--verbose', '--non-interactive']
        result = operation(label, argv, self.case.work, self.environment, timeout_seconds=30)
        if result['status'] != 'completed' or self.case.retained:
            raise ValueError('VeraCrypt inventory did not complete')
        with Path(result['log']).open('rb') as file:
            return veracrypt_listing(result['exit'], file.read(1024**2 + 1), profile_source=profile_source,
                                     allow_empty_mount=allow_empty_mount)

    def detached(self, label, *, cleanup=False):
        if not super().detached(label + '-inventory', cleanup=cleanup):
            return False
        if self.baseline is None:
            return True
        mounts = self.native(label + '-mounts', ['/sbin/mount'], cleanup=cleanup)
        return (mount_record(mounts.decode('utf-8', 'strict'), self.mountpoint) is None
                and self.listing(label + '-engine', cleanup=cleanup) == self.baseline)

    def observe(self, label, *, cleanup=False):
        if not self.source_unchanged():
            raise ValueError('VeraCrypt source changed its original private file identity')
        listing = self.listing(label + '-engine', cleanup=cleanup)
        details = self.native(label + '-diskutil', [DISKUTIL, 'info', '-plist', self.mountpoint], cleanup=cleanup)
        volume = mounted_dos_volume(listing, self.baseline, str(self.source), self.mountpoint, details,
                                    filesystem=self.dos_filesystem, include_uuid=self.include_volume_uuid)
        if {volume['device'], volume['parent']} & set(self.before['disks']['all']):
            raise ValueError('VeraCrypt test volume overlaps a pre-existing disk')
        with held_image_mount(self.mountpoint, volume['device']):
            pass
        return volume

    def keyfile_command(self, label, action, options, keyfile):
        command = 'create' if action == 'create' else 'mount'
        argv = keyfile_arguments([self.binary, command, '--type', self.backend, *options], self.case, action, keyfile)
        result = self.case.private_operation(label, argv, self.case.work, self.environment, self.inputs, timeout_seconds=120)
        terminal_check(self.case, label + '-terminal-protocol', result)
        if action == 'changed-keyfile':
            self.case.check('changed-keyfile-refused', type(result['exit']) is int and result['exit'] > 0
                            and result['diagnostics'].get('no-key') is True)
        else:
            self.case.check(label + '-exit', result['exit'])

    def closed_ciphertext(self):
        info = file_identity(self.source.lstat())
        if not self.source_unchanged() or info['bytes'] != VERACRYPT_FILE_BYTES:
            raise ValueError('The closed VeraCrypt image changed identity or size')
        fd = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as image:
            if file_identity(os.fstat(fd)) != info:
                raise ValueError('The closed image changed before the digest check')
            digest = hashlib.file_digest(image, 'sha256').hexdigest()
            if file_identity(os.fstat(fd)) != info or file_identity(self.source.lstat()) != info:
                raise ValueError('The closed image changed during the digest check')
        return info | {'sha256': digest}

    def exercise(self, _passphrase):
        case = self.case
        self.baseline = self.listing('engine-before')
        case.check('engine-baseline-readable', not any(row['source'] == str(self.source)
                                                        or row.get('mount') == self.mountpoint for row in self.baseline))
        negative = case.recipe['parameters']['negative']
        paths, keys = prepare_binary_keyfiles(case, negative=negative)
        self.keyfile_command('create', 'create', ['--filesystem', 'exfat', str(self.source), '0.5'],
                             (paths['original.bin'], keys['original.bin']))
        self.source_identity = image_identity(self.source, os.getuid())
        case.check('private-vault-created', self.source.stat().st_size == VERACRYPT_FILE_BYTES)
        case.check('create-left-no-attachment', self.detached('after-create'))
        point = Path(self.mountpoint)
        point.mkdir(mode=0o700)
        underlay = mount_root_metadata(point.lstat())
        for label, action in (('open', 'open-write'), ('reopen', 'open-verify')):
            self.keyfile_command(label, action, [str(self.source), self.mountpoint], (paths['clone.bin'], keys['clone.bin']))
            self.volume = self.observe(label + '-mounted')
            case.add_evidence(label + '-native-volume', self.volume)
            case.check(label + '-native-exfat-identified', True)
            observed = exfat_payload(self.mountpoint, self.volume['device'], write=label == 'open')
            case.check(label + '-payload-match', observed == hashlib.sha256(PAYLOAD).hexdigest())
            self.close(label + '-close', label + '-volume-before-close')
            case.check(label + '-detached', self.detached(label + '-after-close'))
            self.volume = None
            if label == 'open' and negative:
                if mount_root_metadata(point.lstat()) != underlay or any(point.iterdir()):
                    raise ValueError('The private mount directory changed after close')
                before = self.closed_ciphertext()
                self.keyfile_command('changed-keyfile', 'changed-keyfile', [str(self.source), self.mountpoint],
                                     (paths['changed.bin'], keys['changed.bin']))
                case.check('changed-keyfile-no-mount', self.detached('refusal-closed') and not os.path.ismount(point)
                           and mount_root_metadata(point.lstat()) == underlay and not any(point.iterdir()))
                after = self.closed_ciphertext()
                case.add_evidence('changed-keyfile-ciphertext', {'before': before, 'after': after})
                case.check('changed-keyfile-ciphertext-stable', before == after)
        case.check('binary-keyfiles-unchanged', {name: keyfile_snapshot(path) for name, path in paths.items()} == keys)
        case.check('ciphertext-identity-stable', self.source_unchanged())


def macos_keyfile_case(case, inputs, identity, state):
    negative = case.recipe['parameters']['negative']
    admit_image_case(case, identity, macos_keyfile_recipe(negative))
    MacVeraCryptKeyfile(case, inputs, state).run()
