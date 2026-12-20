"""Freeze the Debian DEB's installed-helper UFS2 lifecycle."""

from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_recipe import storage_command_assertions, storage_smoke_recipe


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
        create_selection="explicit-native-cli",
        create_input_channel="private-hidden-terminal",
    )
    parameters["profile"].update(filesystem="ufs2", native_filesystem="fuse-ufs")
    steps = recipe["assertions"]
    create = storage_command_assertions("helper", "create")
    start = steps.index(create[0])
    steps[start:start + len(create)] = storage_command_assertions("cli", "create")
    steps[1:1] = [
        assertion("installed-deb-match"), assertion("corrected-ufs2-driver-match"), assertion("ufs-formatter-ready"),
    ]
    return recipe
