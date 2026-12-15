"""Freeze the normal reboot case for an installed OpenBSD CRYPTO vault."""

from lurker_lab.suites.linux.linux_reboot_recipe import file_reboot_recipe
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


OPERATION = 'openbsd-storage-reboot'


def openbsd_reboot_recipe():
    recipe = storage_smoke_recipe('openbsd', 'S03')
    recipe.update(id='V10', suite='storage',
                  key='openbsd/V10/softraid/ufs2/inner/file/mixed/cli/passphrase/aes/default')
    return file_reboot_recipe(recipe, OPERATION)
