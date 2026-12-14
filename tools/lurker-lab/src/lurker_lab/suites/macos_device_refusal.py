"""Refuse unsafe APFS creates on one private, file-backed GPT disk."""

import hashlib
import os
from pathlib import Path
import stat

from .age_passphrase import terminal_check
from .catalog import assertion, key_for
from .file_objects import identity as file_identity
from .installed import installed_under_lock
from .installed_helper import installed_package_unchanged
from .macos_image_case import DISKUTIL, HDIUTIL, admit_image_case, held_image_mount
from .macos_partition_evidence import PARTITION_IMAGE_BYTES, macos_partition_node, macos_partition_only
from .macos_partition_storage import MacVirtualPartition
from .private_cleanup import cleanup_private_trees


SENTINEL = b'Lurker M06 private HFS+ data partition.\n'
UNSAFE = 'Select an unmounted external data partition. Whole disks and internal disks are refused.'
REFUSALS = {'no-force': 'APFS partition creation erases data and requires --force.',
            'whole-disk': UNSAFE, 'mounted-partition': UNSAFE}


def macos_device_policy_recipe():
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable',
                                           'virtual-data-partition-admitted', 'device-policy-admitted')]
    for label in REFUSALS:
        checks.extend((assertion(label + '-terminal-protocol'), assertion(label + '-exit', 1),
                       assertion(label + '-diagnostic'), assertion(label + '-preserved')))
    checks.extend((assertion('installed-source-unchanged'), assertion('cleanup-complete')))
    return {'schema': 1, 'key': 'macos/M06/none/none/inner/device/mixed/cli/none/none/negative-policy-blocked',
            'host': 'macos', 'id': 'M06', 'suite': 'storage', 'operation': 'macos-device-policy',
            'artifact_kind': 'installed', 'timeout_seconds': 900, 'requires': [key_for('macos', 'B05')],
            'fixture': 'private-virtual-gpt-partition', 'privilege': 'mixed', 'phase': 'exercise',
            'cleanup': 'release-owned-storage', 'assertions': checks,
            'parameters': {'backend': 'apfs', 'volume_encrypted': False, 'negative': True,
                           'private_diagnostics': {label: {'refused': text} for label, text in REFUSALS.items()}}}


def private_image_digest(lifecycle, limit):
    """Bind every byte, including both GPT copies, to the original private inode."""
    if not lifecycle.source_unchanged():
        raise ValueError('private image identity changed before hashing')
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(lifecycle.source, flags), 'rb') as image:
        info = os.fstat(image.fileno())
        if (not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != lifecycle.source_identity
                or not 0 < info.st_size <= limit):
            raise ValueError('private image changed or exceeds the fixture size limit')
        digest = hashlib.file_digest(image, 'sha256').hexdigest()
        if any(file_identity(item) != file_identity(info) for item in
               (os.fstat(image.fileno()), lifecycle.source.lstat())):
            raise ValueError('private image changed during hashing')
        return digest


class MacDeviceRefusal(MacVirtualPartition):
    def __init__(self, case, inputs, identity, state):
        super().__init__(case, inputs, state, 'apfs')
        self.identity, self.package = identity, state
        self.partition = self.whole_node = self.digest = None
        self.mounted = False

    def sentinel(self):
        with held_image_mount(self.mountpoint, self.partition['partition']) as (root, device):
            if not os.fstatvfs(root).f_flag & os.ST_RDONLY:
                raise ValueError('the HFS+ test mount is writable')
            descriptor = os.open('sentinel', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
            with os.fdopen(descriptor, 'rb') as stream:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != device:
                    raise ValueError('the HFS+ sentinel is not on the original data partition')
                return hashlib.sha256(stream.read(len(SENTINEL) + 1)).hexdigest()

    def verify(self, label, *, cleanup=False):
        digest = private_image_digest(self, PARTITION_IMAGE_BYTES + 16 * 1024**2)
        current = self.inventory(label + '-inventory', cleanup=cleanup)
        part = self.observe_partition(label, 'Apple_HFS', current=current, cleanup=cleanup,
                                      mounted_at=self.mountpoint if self.mounted else None)
        if part != self.partition or not macos_partition_only(current, self.before, part):
            raise ValueError('the original test partition changed')
        whole = macos_partition_node('/dev/' + part['whole'], whole=True)
        sentinel = self.sentinel() if self.mounted else None
        self.case.add_evidence(label + '-fixture', {'partition': part, 'whole_node': whole, 'image_sha256': digest,
                                                    'sentinel_sha256': sentinel})
        if (whole != self.whole_node or digest != self.digest
                or self.mounted and sentinel != hashlib.sha256(SENTINEL).hexdigest()):
            raise ValueError('the virtual disk, partition table or sentinel changed')
        return current

    def refuse(self, label, passphrase):
        case = self.case
        if label not in REFUSALS or self.mounted != (label == 'mounted-partition'):
            raise ValueError('the requested refusal differs from the original fixture state')
        target = '/dev/' + self.partition['whole'] if label == 'whole-disk' else self.partition['source']
        force = [] if label == 'no-force' else ['--force']
        before = self.verify(label + '-before')
        result = case.private_terminal_operation(
            label, [self.binary, 'create', '--type', 'apfs', *force, target], case.work, self.environment, self.inputs,
            ['Passphrase: ', 'Confirm passphrase: '], [passphrase, passphrase], timeout_seconds=90)
        terminal_check(case, label + '-terminal-protocol', result)
        case.check(label + '-exit', result['exit'])
        case.check(label + '-diagnostic', result['diagnostics']['refused'])
        case.check(label + '-preserved', self.verify(label + '-after') == before)

    def exercise(self, passphrase):
        seed = self.source.parent / 'seed'
        seed.mkdir(mode=0o700)
        (seed / 'sentinel').write_bytes(SENTINEL)
        self.prepare_partition(seed=seed)
        self.whole_node = macos_partition_node('/dev/' + self.partition['whole'], whole=True)
        self.digest = private_image_digest(self, PARTITION_IMAGE_BYTES + 16 * 1024**2)
        self.case.check('device-policy-admitted', self.whole_node[2] != self.partition['node'][2])
        self.refuse('no-force', passphrase)
        self.refuse('whole-disk', passphrase)
        Path(self.mountpoint).mkdir(mode=0o700)
        self.verify('before-readonly-mount')
        self.native('mount-hfs', [DISKUTIL, 'mount', 'readOnly', '-mountPoint', self.mountpoint, self.partition['source']])
        self.mounted = True
        self.refuse('mounted-partition', passphrase)
        installed = installed_package_unchanged(self.package)
        self.case.add_evidence('installed-source-final', installed)
        self.case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])

    def cleanup(self):
        try:
            if self.case.retained:
                return {'clean': False, 'problem': 'retained-command'}
            if self.partition is not None:
                if self.mounted:
                    self.verify('before-unmount', cleanup=True)
                    self.native('unmount-hfs', [DISKUTIL, 'unmount', self.partition['source']], cleanup=True)
                    self.mounted = False
                self.verify('before-detach', cleanup=True)
                self.native('detach-fixture', [HDIUTIL, 'detach', '/dev/' + self.partition['whole']], cleanup=True)
            if not self.detached('final-inventory', cleanup=True):
                return {'clean': False, 'problem': 'original-disk-inventory-not-restored'}
            return cleanup_private_trees(self.case)
        except (OSError, ValueError, KeyError, TypeError) as error:
            return {'clean': False, 'problem': str(error)}


def macos_device_policy(case, inputs, identity, state, owner):
    admit_image_case(case, identity, macos_device_policy_recipe())
    if (not installed_under_lock(state, owner) or any(owner.get(key) != getattr(identity, key)
                                                     for key in ('host_id', 'uid', 'machine', 'boot'))):
        raise ValueError('Mac refusal requires the original host and installation lock')
    MacDeviceRefusal(case, inputs, identity, state).run()
