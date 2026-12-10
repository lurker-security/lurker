"""Run installed R02 directory engines on their plain FreeBSD UFS2 backing."""

import os
import platform

from .bundles import load_json
from .directory_preferences import (DirectoryPreferences, case_sessions, directory_preferences_recipe,
                                    writable_freebsd_preferences_mount)
from .freebsd_backing_case import PEFS_TOOLS
from .freebsd_plain_ufs2 import administrator_plain_ufs2_source
from .freebsd_state import storage_restored
from .mount_paths import mount_root_metadata
from .mount_probe import case_mount_probe
from .pkg_inputs import administrator_file
from .pkg_program import administrator_python
from .qualification_scope import DIRECTORY_ENGINES


OPERATION = 'freebsd-preferences'
BACKENDS = (*DIRECTORY_ENGINES, 'pefs')


def freebsd_preferences_recipe(backend):
    if backend not in BACKENDS:
        raise ValueError('FreeBSD R02 requires an assigned directory engine')
    return directory_preferences_recipe('freebsd', backend, 'ufs2', OPERATION)


def registered_mount_matches(identity, mount):
    if not isinstance(identity, str) or not identity:
        return False
    if not identity.startswith('freebsd-fsid:'):
        prefix = f"{mount['source']} on {mount['mountpoint']} ({mount['filesystem']}"
        return identity.startswith(prefix + ',') or identity == prefix + ')'
    try:
        native = load_json(identity.removeprefix('freebsd-fsid:').encode())
        fsid = native['fsid']
        return (isinstance(fsid, list) and len(fsid) == 8 and all(type(value) is int and 0 <= value <= 255 for value in fsid)
                and mount['mount_id'] == 'fsid:' + bytes(fsid).hex() and native['source'] == mount['source']
                and native['target'] == mount['mountpoint'] and native['filesystem'] == mount['filesystem'])
    except (KeyError, TypeError, ValueError):
        return False


class FreeBSDPreferences(DirectoryPreferences):
    filesystem = 'ufs2'
    storage_restored = staticmethod(storage_restored)

    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        if self.cli != '/usr/local/bin/lurker':
            raise ValueError('FreeBSD preferences require the native installed CLI')
        try:
            self.sudo, _ = administrator_file(identity.sudo)
            self.admin = administrator_python()
            if self.backend == 'pefs':
                for name in PEFS_TOOLS:
                    administrator_file(name)
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': 'freebsd.ufs2-preferences-tools', 'problem': str(error)})
        self.program = administrator_plain_ufs2_source()
        self.compiled, self.probe = case_mount_probe(case, inputs.tools['cc'], self.environment)

    def cli_argv(self, action, operands):
        command = super().cli_argv(action, operands)
        return [self.sudo, '-n', '--', *command] if self.backend == 'pefs' else command

    def observe_mount(self):
        current = self.probe.read_mount(str(self.point))
        if (self.cipher is None or mount_root_metadata(self.vault.lstat()) != self.cipher
                or current['root']['uid'] != self.identity.uid
                or not writable_freebsd_preferences_mount(current, self.backend)
                or current['mount_id'] == self.backing['backing']['superblock']['mount_id']):
            raise ValueError('FreeBSD plaintext mount differs from the original directory vault')
        if self.backend == 'pefs':
            if current['source'] != str(self.vault):
                raise ValueError('PEFS mounted a different ciphertext directory')
        else:
            [session] = case_sessions(self.vault, self.point)
            if (session['backend'] != self.backend or session['source'] != str(self.vault) or session['mountpoint'] != str(self.point)
                    or session['source_identity'] != {name: self.cipher[name] for name in ('device', 'inode')}
                    or not registered_mount_matches(session['mount_identity'], current)):
                raise ValueError('FreeBSD session differs from the native folder mount')
        return current


def freebsd_preferences_case(case, inputs, identity, state, owner):
    expected = freebsd_preferences_recipe(case.recipe['parameters']['backend'])
    if (identity.system != 'FreeBSD' or platform.system() != 'FreeBSD' or identity.host_id != 'freebsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('FreeBSD preferences require the original assigned login and recipe')
    FreeBSDPreferences(case, inputs, identity, state, owner).run()
