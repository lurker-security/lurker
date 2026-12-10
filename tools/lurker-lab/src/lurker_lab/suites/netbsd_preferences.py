"""Run R02 with the installed NetBSD CryFS engine on plain FFSv2."""

import os
import platform

from .directory_preferences import (DirectoryPreferences, case_sessions, directory_preferences_recipe,
                                    registered_native_mount_matches)
from .mount_paths import mount_root_metadata
from .mount_probe import case_mount_probe
from .netbsd_cryfs_mapping import cryfs_mount_matches
from .netbsd_guard import administrator_python, root_path
from .netbsd_plain_ffs import administrator_netbsd_plain_ffs_source


OPERATION = 'netbsd-preferences'


def netbsd_preferences_recipe():
    return directory_preferences_recipe('netbsd', 'cryfs', 'ufs2', OPERATION)


class NetBSDPreferences(DirectoryPreferences):
    filesystem = 'ufs2'

    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        if self.cli != '/usr/pkg/bin/lurker':
            raise ValueError('NetBSD preferences require the native installed CLI')
        try:
            if identity.sudo != '/usr/pkg/bin/sudo' or not os.access(root_path(identity.sudo, single=True), os.X_OK):
                raise ValueError('NetBSD preferences require native executable sudo')
            self.sudo = identity.sudo
            self.admin = administrator_python()
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': 'netbsd.ffs2-preferences-tools', 'problem': str(error)})
        self.program = administrator_netbsd_plain_ffs_source()
        self.compiled, self.probe = case_mount_probe(case, inputs.tools['cc'], self.environment)

    def observe_mount(self):
        current = self.probe.read_mount(str(self.point))
        if (self.cipher is None or mount_root_metadata(self.vault.lstat()) != self.cipher
                or current['root']['uid'] != self.identity.uid or current['fsid_authority'] != 'descriptor'
                or not cryfs_mount_matches(current, str(self.vault))):
            raise ValueError('NetBSD plaintext mount differs from the original CryFS vault')
        [session] = case_sessions(self.vault, self.point)
        if (session['backend'] != 'cryfs' or session['source'] != str(self.vault) or session['mountpoint'] != str(self.point)
                or session['readonly'] is not False
                or session['source_identity'] != {name: self.cipher[name] for name in ('device', 'inode')}
                or session['mounted_directory'] != {name: current['root'][name] for name in ('device', 'inode')}
                or not registered_native_mount_matches(session['mount_identity'], current, 'netbsd')):
            raise ValueError('NetBSD CryFS session differs from the native folder mount')
        return current

    def payload_request(self, phase, mount):
        return {'schema': 1, 'phase': phase, 'mount': mount, 'work': str(self.case.work),
                'compiled': self.compiled, 'vault': str(self.vault)}

    @staticmethod
    def storage_restored(before, after):
        return before == after


def netbsd_preferences_case(case, inputs, identity, state, owner):
    expected = netbsd_preferences_recipe()
    if (identity.system != 'NetBSD' or platform.system() != 'NetBSD' or identity.host_id != 'netbsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('NetBSD preferences require the original assigned login and recipe')
    NetBSDPreferences(case, inputs, identity, state, owner).run()
