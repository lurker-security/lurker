"""Reopen the installed NetBSD CryFS vault on its original plain FFSv2 image."""

import os
from pathlib import Path
import platform

from lurker_lab.suites.bsd.bsd_directory_access import bsd_directory_access_and_features
from lurker_lab.suites.linux.linux_directory_reboot import directory_reboot_recipe, run_directory_reboot_case
from lurker_lab.common.mount_paths import mount_root_metadata
from .netbsd_preferences import NetBSDPreferences, netbsd_directory_lifecycle_recipe


OPERATION = 'netbsd-directory-reboot'


def netbsd_directory_reboot_recipe():
    return directory_reboot_recipe(netbsd_directory_lifecycle_recipe(), OPERATION, 'ufs2')


class NetBSDDirectoryReboot(NetBSDPreferences):
    reboot_backing = True

    def prepare_mountpoint(self):
        super().prepare_mountpoint()
        self.underlay = mount_root_metadata(self.point.lstat())
        self.underlay_fsid = os.statvfs(self.point).f_fsid

    def reopen_backing(self, checkpoint):
        case = self.case
        try:
            current = mount_root_metadata(self.point.lstat())
            if (self.probe.mount_present(str(self.point)) or os.statvfs(self.point).f_fsid != checkpoint['underlay_fsid']
                    or current != checkpoint['underlay'] | {'device': current['device']}):
                raise ValueError('NetBSD still has the old plaintext mount or a different mountpoint')
            remounted = self.backing_action('reopen', 'reboot-reopen-backing')
            released = remounted['previous_release']
            self.backing = {name: value for name, value in remounted.items() if name != 'previous_release'}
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


def netbsd_directory_reboot_case(case, context):
    identity = context['identity']
    expected = netbsd_directory_reboot_recipe()
    if (identity.system != 'NetBSD' or identity.system != platform.system() or identity.host_id != 'netbsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory reboot requires its original NetBSD login and recipe')
    return run_directory_reboot_case(case, context, NetBSDDirectoryReboot, bsd_directory_access_and_features)
