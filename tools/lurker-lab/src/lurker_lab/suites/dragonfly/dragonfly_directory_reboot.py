"""Reopen an installed DragonFly directory vault on its original HAMMER2 image."""

import os
from pathlib import Path
import platform

from lurker_lab.suites.bsd.bsd_directory_access import bsd_directory_access_and_features
from .dragonfly_plain_hammer2 import same_reopened_hammer2
from .dragonfly_preferences import DragonFlyPreferences, dragonfly_directory_lifecycle_recipe
from lurker_lab.suites.linux.linux_directory_reboot import directory_reboot_recipe, run_directory_reboot_case
from lurker_lab.common.mount_paths import mount_root_metadata


OPERATION = 'dragonfly-directory-reboot'


def dragonfly_directory_reboot_recipe(backend):
    return directory_reboot_recipe(dragonfly_directory_lifecycle_recipe(backend), OPERATION, 'hammer2')


class DragonFlyDirectoryReboot(DragonFlyPreferences):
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
                    or current != checkpoint['underlay'] | {'device': current['device']} or self.session_remains()):
                raise ValueError('DragonFly still has the old directory session or a different mountpoint')
            remounted = self.backing_action('reopen', 'reboot-reopen-backing')
            released = remounted.pop('previous_release')
            self.backing = remounted
            proved = (self.backing['boot'] == self.identity.boot
                      and same_reopened_hammer2(checkpoint['backing'], self.backing)
                      and released['kernel_vnodes'] == released['process_references'] == 0)
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('reboot-reopen-error', {'problem': str(error)})
            proved = False
        case.check('original-reboot-resources-released', proved)
        self.vault = Path(self.backing['directory']['path']) / 'vault'
        self.cipher = mount_root_metadata(self.vault.lstat())
        expected = checkpoint['cipher'] | {'device': self.backing['directory']['device']}
        case.add_evidence('original-ciphertext-directory', {'expected': expected, 'observed': self.cipher})
        case.check('original-ciphertext-directory', self.cipher == expected)

    def payload_request(self, phase, mount):
        request = super().payload_request(phase, mount)
        if self.after_reboot:
            request['confirmed_reboot'] = True
        return request


def dragonfly_directory_reboot_case(case, context):
    identity = context['identity']
    expected = dragonfly_directory_reboot_recipe(case.recipe['parameters']['backend'])
    if (identity.system != 'DragonFly' or identity.system != platform.system() or identity.host_id != 'dragonflybsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory reboot requires its original DragonFly login and recipe')
    return run_directory_reboot_case(case, context, DragonFlyDirectoryReboot, bsd_directory_access_and_features)
