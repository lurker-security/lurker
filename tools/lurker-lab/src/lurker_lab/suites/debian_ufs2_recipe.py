"""Freeze the Debian DEB's installed-helper UFS2 lifecycle."""

from .catalog import assertion
from .schema import case_key
from .storage_recipe import storage_smoke_recipe


def debian_ufs2_recipe():
    recipe = storage_smoke_recipe("debian", "S04")
    key = "debian/D02/luks/ufs2/container/file/mixed/helper/passphrase/aes/default"
    case_key(key)
    recipe.update(key=key, id="D02", suite="platform", operation="debian-ufs2-helper")
    parameters = recipe["parameters"]
    parameters.update(
        filesystem_option="ufs2",
        package_format="deb",
        driver_capability="host.linux-ufs2",
        formatter="makefs-freebsd",
    )
    parameters["profile"].update(filesystem="ufs2", native_filesystem="fuse-ufs")
    steps = recipe["assertions"]
    steps[1:1] = [assertion("installed-deb-match"), assertion("corrected-ufs2-driver-match")]
    return recipe
