"""Freeze V04 wrong-passphrase recovery for native Linux Btrfs file routes."""

from lurker_lab.suites.planning.catalog import assertion
from .linux_btrfs_recipe import linux_btrfs_lifecycle_recipe


WRONG_OPEN_ASSERTIONS = (
    "wrong-open-installed-source-match",
    "wrong-open-ciphertext-admitted",
    "wrong-open-terminal-protocol",
    "wrong-open-rejected-credential",
    "wrong-open-left-no-session",
    "wrong-open-ciphertext-unchanged",
)


def linux_luks_refusal_recipe(host, *, backend="luks"):
    recipe = linux_btrfs_lifecycle_recipe(host, "V04", backend=backend)
    refused = ('No device header detected with this passphrase.' if backend == 'veracrypt'
               else 'No key available with this passphrase.')
    recipe["parameters"]["private_diagnostics"] = {
        "wrong-passphrase": {"no-key": refused},
    }
    steps = []
    for item in recipe["assertions"]:
        steps.append(item)
        if item["id"] == "close-write-native-resources-released":
            steps.extend(assertion(name) for name in WRONG_OPEN_ASSERTIONS)
    recipe["assertions"] = steps
    return recipe
