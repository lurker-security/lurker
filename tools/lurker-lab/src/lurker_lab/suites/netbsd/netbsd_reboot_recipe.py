"""Freeze normal reboot cases for the installed NetBSD CGD vault."""

from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.linux.linux_reboot_recipe import file_reboot_recipe
from lurker_lab.suites.planning.reboot_policy import PLATFORM_REBOOT_KEYS
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


OPERATION = 'netbsd-storage-reboot'


def netbsd_reboot_recipe(identifier='V10'):
    recipe = storage_smoke_recipe('netbsd', 'S03')
    if identifier == 'V10':
        recipe.update(id='V10', suite='storage',
                      key='netbsd/V10/cgd/ufs2/inner/file/mixed/cli/passphrase/aes/default')
        return file_reboot_recipe(recipe, OPERATION)
    if identifier != 'N06':
        raise ValueError('NetBSD reboot requires its assigned CGD case')
    recipe.update(id='N06', suite='platform', key=PLATFORM_REBOOT_KEYS['netbsd'])
    recipe['parameters'].update(filesystem_option='zfs', create_selection='explicit-native-cli')
    recipe['parameters']['profile'].update(filesystem='zfs', native_filesystem='zfs')
    recipe = file_reboot_recipe(recipe, OPERATION)
    checks = recipe['assertions']
    offset = next(i for i, step in enumerate(checks) if step['id'] == 'open-verify-writable')
    checks.insert(offset + 1, assertion('original-exported-pool-imported-without-force'))
    return recipe
