"""Freeze a normal reboot case for the installed DragonFly LUKS1 vault."""

from lurker_lab.suites.linux.linux_reboot_recipe import file_reboot_recipe
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


OPERATION = 'dragonfly-storage-reboot'


def dragonfly_reboot_recipe():
    recipe = storage_smoke_recipe('dragonflybsd', 'S03')
    recipe.update(id='V10', suite='storage',
                  key='dragonflybsd/V10/luks1/ufs1/inner/file/mixed/cli/passphrase/aes/default')
    return file_reboot_recipe(recipe, OPERATION)
