"""Verify ordinary close refusal while the assigned Linux directory vault is busy."""

import os
import platform

from lurker_lab.suites.directories.directory_busy import directory_busy_recipe
from .linux_preferences import LinuxPreferences, linux_preferences_recipe


OPERATION = 'linux-directory-busy-close'


def linux_directory_busy_recipe(host, backend):
    return directory_busy_recipe(linux_preferences_recipe(host, backend)) | {'operation': OPERATION}


def linux_directory_busy_case(case, inputs, identity, state, owner):
    expected = linux_directory_busy_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory busy close requires its original Linux login and recipe')
    LinuxPreferences(case, inputs, identity, state, owner).run()
