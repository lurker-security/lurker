"""Check the installed Linux directory vault on a verified plain Btrfs fixture."""

import os
import platform

from .catalog import LINUX
from .directory_preferences import directory_preferences_recipe
from .linux_directory_access import directory_access_and_features
from .directory_lifecycle import directory_lifecycle_assertions, exercise_directory_lifecycle
from .linux_preferences import LinuxPreferences
from .linux_plain_btrfs import FORMATTERS
from .opensuse_ufs2_access import unrelated_account
from .payload_spec import storage_sources
from .qualification_scope import DIRECTORY_ENGINES
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'linux-directory-lifecycle'


def linux_directory_lifecycle_recipe(host, backend, filesystem='btrfs', *, identifier='V02'):
    if (host not in LINUX or backend not in DIRECTORY_ENGINES or filesystem not in {*FORMATTERS, 'ufs2'}
            or identifier not in ('V02', 'L05') or identifier == 'L05' and filesystem != 'ufs2'):
        raise ValueError('Directory lifecycle requires its assigned Linux host and engine')
    recipe = directory_preferences_recipe(host, backend, filesystem, OPERATION)
    recipe.update(id=identifier, suite='platform' if identifier == 'L05' else 'storage',
                  key=recipe['key'].replace('/R02/', f'/{identifier}/'))
    recipe['parameters']['inputs'] = storage_sources()
    if filesystem != 'btrfs':
        recipe['parameters']['filesystem'] = filesystem
    names = ['installed-artifact-match']
    if filesystem == 'ntfs':
        names.append('native-ntfs-ready')
    if filesystem == 'ufs2':
        names.extend(('corrected-ufs2-driver-match', 'ufs-formatter-ready'))
    recipe['assertions'] = directory_lifecycle_assertions(filesystem, names)
    return recipe


class LinuxDirectoryLifecycle(LinuxPreferences):
    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        try:
            self.unrelated = unrelated_account()
        except (OSError, KeyError, ValueError) as error:
            case.block('setup', {'capability': 'unrelated-account', 'problem': str(error)})

    def exercise(self, secret):
        def observe(lifecycle, mount):
            directory_access_and_features(lifecycle, mount, lifecycle.unrelated)
        return exercise_directory_lifecycle(self, secret, observe)


def linux_directory_lifecycle_case(case, inputs, identity, state, owner, archive):
    parameters = case.recipe['parameters']
    expected = linux_directory_lifecycle_recipe(identity.host_id, parameters['backend'], parameters.get('filesystem', 'btrfs'),
                                                identifier=case.recipe['id'])
    if (identity.system != platform.system() or identity.system != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory lifecycle requires its original Linux login and recipe')
    lifecycle = LinuxDirectoryLifecycle(case, inputs, identity, state, owner)
    prepare_storage_case_inputs(case, archive)
    lifecycle.run()
