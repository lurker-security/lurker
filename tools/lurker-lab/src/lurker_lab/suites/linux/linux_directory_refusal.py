"""Verify that installed directory create preserves an existing destination."""

import os
import platform

from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.directories.directory_preferences import directory_destination_recipe, directory_preferences_recipe
from .linux_preferences import LinuxPreferences
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


OPERATION = 'linux-directory-refusal'


def linux_directory_refusal_recipe(host, backend):
    if host not in LINUX or backend not in DIRECTORY_ENGINES:
        raise ValueError('Directory refusal requires its assigned Linux host and engine')
    return directory_destination_recipe(directory_preferences_recipe(host, backend, 'btrfs', OPERATION))


def linux_directory_refusal_case(case, inputs, identity, state, owner):
    expected = linux_directory_refusal_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory refusal requires its original Linux login and recipe')
    LinuxPreferences(case, inputs, identity, state, owner).run()
