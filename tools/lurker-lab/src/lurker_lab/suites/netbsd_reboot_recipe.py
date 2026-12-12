"""Freeze the normal reboot case for the installed NetBSD CGD vault."""

from .linux_reboot_recipe import file_reboot_recipe
from .storage_recipe import storage_smoke_recipe


OPERATION = 'netbsd-storage-reboot'


def netbsd_reboot_recipe():
    recipe = storage_smoke_recipe('netbsd', 'S03')
    recipe.update(id='V10', suite='recovery',
                  key='netbsd/V10/cgd/ufs2/inner/file/mixed/cli/passphrase/aes/default')
    return file_reboot_recipe(recipe, OPERATION)
