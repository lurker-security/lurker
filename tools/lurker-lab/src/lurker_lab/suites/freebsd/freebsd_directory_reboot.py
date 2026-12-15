"""Reopen an installed FreeBSD directory vault on its original UFS2 image."""

import os
from pathlib import Path
import platform

from lurker_lab.suites.bsd.bsd_directory_access import bsd_directory_access_and_features
from lurker_lab.suites.directories.directory_preferences import case_sessions
from .freebsd_plain_ufs2 import same_reopened_ufs2
from .freebsd_preferences import freebsd_directory_lifecycle_recipe, FreeBSDPreferences
from lurker_lab.suites.linux.linux_directory_reboot import directory_reboot_recipe, run_directory_reboot_case
from lurker_lab.common.mount_paths import mount_root_metadata


OPERATION = 'freebsd-directory-reboot'


def freebsd_directory_reboot_recipe(backend):
    return directory_reboot_recipe(freebsd_directory_lifecycle_recipe(backend), OPERATION, 'ufs2')


class FreeBSDDirectoryReboot(FreeBSDPreferences):
    reboot_backing = True

    def prepare_mountpoint(self):
        super().prepare_mountpoint()
        self.underlay = mount_root_metadata(self.point.lstat())
        self.underlay_fsid = os.statvfs(self.point).f_fsid

    def reopen_backing(self, checkpoint):
        case = self.case
        try:
            original_vault = Path(checkpoint['backing']['directory']['path']) / 'vault'
            current = mount_root_metadata(self.point.lstat())
            if (self.probe.mount_present(str(self.point)) or os.statvfs(self.point).f_fsid != checkpoint['underlay_fsid']
                    or current != checkpoint['underlay'] | {'device': current['device']}
                    or case_sessions(original_vault, self.point)):
                raise ValueError('FreeBSD still has the old directory session or a different mountpoint')
            remounted = self.backing_action('reopen', 'reboot-reopen-backing')
            released = remounted.pop('previous_release')
            self.backing = remounted
            proved = (self.backing['boot'] == self.identity.boot
                      and same_reopened_ufs2(checkpoint['backing'], self.backing)
                      and released['kernel_mds'] == released['process_references'] == 0)
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('reboot-reopen-error', {'problem': str(error)})
            proved = False
        case.check('original-reboot-resources-released', proved)
        self.vault = Path(self.backing['directory']['path']) / 'vault'
        self.cipher = mount_root_metadata(self.vault.lstat())
        expected = checkpoint['cipher'] | {'device': self.backing['directory']['device']}
        case.add_evidence('original-ciphertext-directory', {'expected': expected, 'observed': self.cipher})
        case.check('original-ciphertext-directory', self.cipher == expected)


def freebsd_directory_reboot_case(case, context):
    identity = context['identity']
    expected = freebsd_directory_reboot_recipe(case.recipe['parameters']['backend'])
    if (identity.system != 'FreeBSD' or identity.system != platform.system() or identity.host_id != 'freebsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory reboot requires its original FreeBSD login and recipe')
    return run_directory_reboot_case(case, context, FreeBSDDirectoryReboot, bsd_directory_access_and_features)
