"""Freeze V01 for a regular LUKS2 file with its native Btrfs filesystem."""

from .catalog import LINUX, assertion
from .storage_recipe import storage_smoke_recipe


def linux_btrfs_recipe(host):
    if host not in LINUX:
        raise ValueError("V01 LUKS2/Btrfs requires a native Linux host")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(key=f"{host}/V01/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default",
                  id="V01", suite="storage")
    steps = []
    for step in recipe["assertions"]:
        steps.append(step)
        if step["id"] == "payload-verify-source-chain-stable":
            steps.extend(assertion(name) for name in (
                "reopened-btrfs-owner-access",
                "reopened-btrfs-unrelated-access-denied",
                "btrfs-feature-observations-recorded",
            ))
    recipe["assertions"] = steps
    return recipe
