"""Inspect the create profile left by an installed Linux directory engine."""

import os
import platform

from .directory_profile import directory_profile_recipe
from .linux_preferences import LinuxPreferences, linux_preferences_recipe


OPERATION = 'linux-directory-create-profile'


def linux_directory_profile_recipe(host, backend):
    return directory_profile_recipe(linux_preferences_recipe(host, backend)) | {'operation': OPERATION}


def linux_directory_profile_case(case, inputs, identity, state, owner):
    expected = linux_directory_profile_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory profile inspection requires its original Linux login and recipe')
    LinuxPreferences(case, inputs, identity, state, owner).run()
