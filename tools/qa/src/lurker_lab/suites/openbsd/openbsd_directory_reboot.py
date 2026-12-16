"""Reopen the installed OpenBSD CryFS vault on its original plain FFSv2 image."""

import os
from pathlib import Path
import platform

from lurker_lab.suites.bsd.bsd_directory_access import bsd_directory_access_and_features
from lurker_lab.suites.linux.linux_directory_reboot import directory_reboot_recipe, run_directory_reboot_case
from lurker_lab.common.mount_paths import mount_root_metadata
from .openbsd_preferences import OpenBSDPreferences, openbsd_directory_lifecycle_recipe


OPERATION = 'openbsd-directory-reboot'


def openbsd_directory_reboot_recipe():
    return directory_reboot_recipe(openbsd_directory_lifecycle_recipe(), OPERATION, 'ufs2')


class OpenBSDDirectoryReboot(OpenBSDPreferences):
    reboot_backing = True

    def __init__(self, case, inputs, identity, state, owner, *, after_reboot=False):
        super().__init__(case, inputs, identity, state, owner, after_reboot=after_reboot)
        self.after_reboot = after_reboot

    def prepare_mountpoint(self):
        super().prepare_mountpoint()
        self.underlay = mount_root_metadata(self.point.lstat())
        self.underlay_fsid = os.statvfs(self.point).f_fsid

    def reopen_backing(self, checkpoint):
        case = self.case
        try:
            if self.probe.mount_present(str(self.point)) or self.session_remains():
                raise ValueError('OpenBSD still has the original plaintext mount or CryFS session')
            if (mount_root_metadata(self.point.lstat()) != checkpoint['underlay']
                    or os.statvfs(self.point).f_fsid != checkpoint['underlay_fsid']):
                raise ValueError('OpenBSD plaintext mountpoint has a different underlay')
            remounted = self.backing_action('reopen', 'reboot-reopen-backing')
            released = remounted.pop('previous_release')
            self.backing = remounted
            proved = (self.backing == checkpoint['backing'] | {'boot': self.identity.boot}
                      and released['kernel_vnodes'] == released['process_references'] == 0)
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('reboot-reopen-error', {'problem': str(error)})
            proved = False
        case.check('original-reboot-resources-released', proved)
        self.vault = Path(self.backing['directory']['path']) / 'vault'
        self.cipher = mount_root_metadata(self.vault.lstat())
        case.add_evidence('original-ciphertext-directory', {'expected': checkpoint['cipher'], 'observed': self.cipher})
        case.check('original-ciphertext-directory', self.cipher == checkpoint['cipher'])

    def payload_request(self, phase, mount):
        request = super().payload_request(phase, mount)
        if self.after_reboot:
            request['confirmed_reboot'] = True
        return request


def openbsd_directory_reboot_case(case, context):
    identity = context['identity']
    expected = openbsd_directory_reboot_recipe()
    if (identity.system != 'OpenBSD' or identity.system != platform.system() or identity.host_id != 'openbsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory reboot requires its original OpenBSD login and recipe')
    return run_directory_reboot_case(case, context, OpenBSDDirectoryReboot, bsd_directory_access_and_features)
