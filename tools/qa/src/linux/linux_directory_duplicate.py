"""Run the directory duplicate-open procedure on its assigned Linux backing."""

import os
import platform

from lurker_lab.suites.directories.directory_duplicate import directory_duplicate_recipe
from lurker_lab.suites.directories.directory_preferences import case_sessions
from .linux_preferences import LinuxPreferences, linux_preferences_recipe


OPERATION = 'linux-directory-duplicate'


def linux_directory_duplicate_recipe(host, backend):
    return directory_duplicate_recipe(linux_preferences_recipe(host, backend)) | {'operation': OPERATION}


class LinuxDirectoryDuplicate(LinuxPreferences):
    def duplicate_mountpoint(self):
        return self.point.with_name('duplicate-mount')

    def original_duplicate_mount(self, other, native):
        [session] = case_sessions(self.vault, other)
        return session['mountpoint'] == str(self.point) and super().original_duplicate_mount(other, native)


def linux_directory_duplicate_case(case, inputs, identity, state, owner):
    expected = linux_directory_duplicate_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory duplicate open requires its original Linux login and recipe')
    LinuxDirectoryDuplicate(case, inputs, identity, state, owner).run()
