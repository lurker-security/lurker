"""Inspect the create profile left by an installed Linux directory engine."""

import os
from pathlib import Path
import platform

from lurker_lab.suites.directories.cryfs_profile import cryfs_profile_recipe, inspect_cryfs_create_profile
from lurker_lab.suites.directories.directory_profile import directory_profile_recipe
from .linux_guard import root_path
from .linux_preferences import LinuxPreferences, linux_preferences_recipe


OPERATION = 'linux-directory-create-profile'
CRYFS_BINARY = Path('/usr/lib/lurker/libexec/lurker/backends/cryfs')


def linux_directory_profile_recipe(host, backend):
    preferences = linux_preferences_recipe(host, backend)
    profile_recipe = cryfs_profile_recipe if backend == 'cryfs' else directory_profile_recipe
    return profile_recipe(preferences) | {'operation': OPERATION}


class LinuxCryfsProfile(LinuxPreferences):
    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        self.installed = state['installed']

    def exercise_create_profile(self, secret):
        inspect_cryfs_create_profile(self, secret, CRYFS_BINARY, self.installed, root_path)


def linux_directory_profile_case(case, inputs, identity, state, owner):
    expected = linux_directory_profile_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory profile inspection requires its original Linux login and recipe')
    runner = LinuxCryfsProfile if expected['parameters']['backend'] == 'cryfs' else LinuxPreferences
    runner(case, inputs, identity, state, owner).run()
