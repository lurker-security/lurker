"""Freeze V04 wrong-passphrase recovery for the Linux LUKS2/Btrfs file route."""

from .catalog import LINUX, assertion
from .storage_recipe import storage_smoke_recipe


WRONG_OPEN_ASSERTIONS = (
    "wrong-open-installed-source-match",
    "wrong-open-ciphertext-admitted",
    "wrong-open-terminal-protocol",
    "wrong-open-rejected-credential",
    "wrong-open-left-no-session",
    "wrong-open-ciphertext-unchanged",
)


def linux_luks_refusal_recipe(host):
    if host not in LINUX:
        raise ValueError("V04 LUKS2 requires a native Linux host")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(key=f"{host}/V04/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default",
                  id="V04", suite="storage")
    recipe["parameters"]["private_diagnostics"] = {
        "wrong-passphrase": {"no-key": "No key available with this passphrase."},
    }
    steps = []
    for item in recipe["assertions"]:
        steps.append(item)
        if item["id"] == "close-write-native-resources-released":
            steps.extend(assertion(name) for name in WRONG_OPEN_ASSERTIONS)
    recipe["assertions"] = steps
    return recipe
