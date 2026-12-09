"""Freeze the Linux LUKS2/ext4 regular-file lifecycle."""

from .catalog import LINUX, assertion
from .storage_recipe import storage_smoke_recipe


def linux_ext4_recipe(host):
    if host not in LINUX:
        raise ValueError("V01 LUKS2/ext4 requires a native Linux host")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(key=f"{host}/V01/luks/ext4/inner/file/mixed/cli/passphrase/aes/default",
                  id="V01", suite="storage")
    parameters = recipe["parameters"]
    parameters.update(create_selection="explicit-native-cli", filesystem_option="ext4")
    parameters["profile"].update(filesystem="ext4", native_filesystem="ext4")
    checks = recipe["assertions"]
    after_payload = next(index + 1 for index, check in enumerate(checks) if check["id"] == "payload-verify-source-chain-stable")
    checks[after_payload:after_payload] = [
        assertion("reopened-ext4-owner-access"),
        assertion("reopened-ext4-unrelated-access-denied"),
        assertion("ext4-feature-observations-recorded"),
    ]
    return recipe
