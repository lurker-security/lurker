"""Run installed R02 directory engines on their plain Linux Btrfs backing."""

import os
from pathlib import Path
import platform

from lurker_lab.suites.directories.directory_credential_recipe import directory_credential_recipe

from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.directories.directory_preferences import DirectoryPreferences, case_sessions, directory_preferences_recipe, writable_fuse
from .linux_block_file_recipe import require_apfs_formatter, require_hammer2_formatter
from .linux_guard import administrator_python, root_path
from .linux_ntfs_case import require_native_ntfs
from .linux_plain_btrfs import FORMATTERS, administrator_plain_btrfs_source, plain_tool
from .linux_plain_ufs2 import administrator_plain_ufs2_source
from .linux_state import mount_inventory, storage_restored
from .linux_ufs_module import admit_corrected_ufs2_driver, admit_writable_ufs1, read_ufs_formatter
from .linux_zfs_identity import require_zfs_tools
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import linux_mount_identity, mount_unescape
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


OPERATION = 'linux-preferences'


def linux_preferences_recipe(host, backend):
    if host not in LINUX or backend not in DIRECTORY_ENGINES:
        raise ValueError('Linux R02 requires an assigned directory engine')
    return directory_preferences_recipe(host, backend, 'btrfs', OPERATION)


class LinuxDirectory(DirectoryPreferences):
    storage_restored = staticmethod(storage_restored)

    def mount_identity(self):
        descriptor = open_mount_directory(str(self.point))
        try:
            return linux_mount_identity(str(self.point), descriptor)
        finally:
            os.close(descriptor)

    def observe_mount(self):
        current = self.mount_identity()
        if (self.cipher is None or mount_root_metadata(self.vault.lstat()) != self.cipher
                or current['root']['uid'] != self.identity.uid or current['root']['device'] == self.cipher['device']
                or not writable_fuse(current)):
            raise ValueError('Linux plaintext mount differs from the assigned ciphertext fixture')
        [session] = case_sessions(self.vault, self.point)
        raw = session['mount_identity']
        if (session['backend'] != self.backend or session['source'] != str(self.vault) or session['mountpoint'] != str(self.point)
                or session['source_identity'] != {name: self.cipher[name] for name in ('device', 'inode')}
                or raw not in Path('/proc/self/mountinfo').read_text().splitlines()):
            raise ValueError('Installed directory session differs from the assigned native mount')
        [row] = mount_inventory(raw)
        if str(row['id']) != current['mount_id'] or mount_unescape(row['mountpoint']) != str(self.point):
            raise ValueError('Installed directory session refers to a different native mount ID')
        return current


class LinuxPreferences(LinuxDirectory):
    filesystem = 'btrfs'
    reboot_backing = False

    def __init__(self, case, inputs, identity, state, owner, *, after_reboot=False):
        super().__init__(case, inputs, identity, state, owner, after_reboot=after_reboot)
        self.filesystem = case.recipe['parameters'].get('filesystem', 'btrfs')
        try:
            self.sudo = str(root_path(Path(identity.sudo).resolve(strict=True)))
            self.admin = administrator_python()
            if self.filesystem in {'ufs1', 'hammer2', 'apfs'}:
                names = ('mount', 'umount')
            elif self.filesystem == 'ufs2':
                names = ('umount',)
            elif self.filesystem == 'zfs':
                names = ('mount',)
            else:
                names = (FORMATTERS[self.filesystem][0], 'mount', 'umount')
            for name in names:
                plain_tool(name)
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': f'linux.plain-{self.filesystem}-tools', 'problem': str(error)})
        if self.filesystem == 'hammer2':
            require_hammer2_formatter(case)
        if self.filesystem == 'zfs':
            require_zfs_tools(case, labels=False)
        if self.filesystem == 'apfs':
            require_apfs_formatter(case)
        if self.filesystem in {'ufs1', 'ufs2'}:
            driver_sha256 = (admit_writable_ufs1(case, identity) if self.filesystem == 'ufs1'
                             else admit_corrected_ufs2_driver(case, inputs))
            formatter = read_ufs_formatter(self.environment)
            if not formatter['ready']:
                case.block('setup', {'capability': 'tool.makefs-freebsd', 'observed': formatter})
            case.add_evidence('ufs-formatter', formatter)
            case.check('ufs-formatter-ready', True)
            if self.filesystem == 'ufs1':
                self.ufs_module_sha256 = driver_sha256
                self.program = administrator_plain_btrfs_source('ufs1', native_filesystem='ufs',
                                                                  ufs1_formatter={name: formatter[name] for name in ('path', 'sha256')})
            else:
                self.program = administrator_plain_ufs2_source(formatter, driver_sha256)
            return
        driver = require_native_ntfs(case, identity, self.environment) if self.filesystem == 'ntfs' else self.filesystem
        self.program = administrator_plain_btrfs_source(self.filesystem, native_filesystem=driver,
                                                         allow_reboot=self.reboot_backing)


def linux_preferences_case(case, inputs, identity, state, owner):
    expected = linux_preferences_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if case.recipe['id'] == 'R07':
        expected = directory_credential_recipe(expected)
    if (identity.system != platform.system() or identity.system != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Linux preferences require the original assigned login and recipe')
    LinuxPreferences(case, inputs, identity, state, owner).run()
