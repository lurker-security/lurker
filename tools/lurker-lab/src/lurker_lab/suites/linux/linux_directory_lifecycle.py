"""Check the installed Linux directory vault on a verified native backing."""

import os
import platform

from lurker_lab.suites.planning.catalog import LINUX, assertion
from lurker_lab.suites.directories.directory_preferences import directory_preferences_recipe
from .linux_directory_access import directory_access_and_features
from lurker_lab.suites.directories.directory_lifecycle import directory_lifecycle_assertions, exercise_directory_lifecycle
from .linux_preferences import LinuxPreferences
from .linux_plain_btrfs import DIRECTORY_FILESYSTEMS
from .linux_ufs_module import read_ufs_module
from .opensuse_ufs2_access import unrelated_account
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'linux-directory-lifecycle'


def linux_directory_lifecycle_recipe(host, backend, filesystem='btrfs', *, identifier='V02'):
    if (host not in LINUX or backend not in DIRECTORY_ENGINES or filesystem not in DIRECTORY_FILESYSTEMS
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
    if filesystem == 'ufs1':
        names.extend(('ufs-module-selected', 'ufs-formatter-ready'))
    if filesystem == 'hammer2':
        names.append('hammer2-formatter-ready')
    if filesystem == 'zfs':
        names.append('native-openzfs-tools-ready')
    if filesystem == 'apfs':
        names.append('apfs-formatter-ready')
    recipe['assertions'] = directory_lifecycle_assertions(filesystem, names)
    if filesystem == 'ufs1':
        index = next(i for i, step in enumerate(recipe['assertions']) if step['id'] == 'create-terminal-protocol')
        recipe['assertions'].insert(index, assertion('backing-loaded-ufs-module-match'))
    return recipe


class LinuxDirectoryLifecycle(LinuxPreferences):
    def __init__(self, case, inputs, identity, state, owner, *, after_reboot=False):
        super().__init__(case, inputs, identity, state, owner, after_reboot=after_reboot)
        try:
            self.unrelated = unrelated_account()
        except (OSError, KeyError, ValueError) as error:
            case.block('setup', {'capability': 'unrelated-account', 'problem': str(error)})

    def exercise(self, secret):
        if self.filesystem == 'ufs1':
            loaded = read_ufs_module(self.identity, require_loaded=True)
            self.case.add_evidence('plain-ufs1-loaded-module', loaded)
            self.case.check('backing-loaded-ufs-module-match', loaded['ready']
                            and loaded['module'].get('sha256') == self.ufs_module_sha256)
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
