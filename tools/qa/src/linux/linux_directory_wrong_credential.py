"""Verify wrong-passphrase refusal and a successful reopen of the same directory vault."""

import os
import platform

from lurker_lab.suites.directories.directory_preferences import directory_wrong_credential_recipe
from .linux_preferences import LinuxPreferences, linux_preferences_recipe


OPERATION = 'linux-directory-wrong-credential'


def linux_directory_wrong_credential_recipe(host, backend):
    return directory_wrong_credential_recipe(linux_preferences_recipe(host, backend)) | {'operation': OPERATION}


def linux_directory_wrong_credential_case(case, inputs, identity, state, owner):
    expected = linux_directory_wrong_credential_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory wrong-passphrase case requires its original Linux login and recipe')
    LinuxPreferences(case, inputs, identity, state, owner).run()
