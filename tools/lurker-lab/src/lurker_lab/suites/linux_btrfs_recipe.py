"""Freeze V01 for regular LUKS files with a native Btrfs filesystem."""

from .catalog import LINUX, assertion
from .storage_recipe import storage_smoke_recipe


def linux_btrfs_recipe(host, *, backend="luks"):
    if host not in LINUX or backend not in ("luks", "luks1"):
        raise ValueError("V01 LUKS/Btrfs requires an admitted format and native Linux host")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(key=f"{host}/V01/{backend}/btrfs/inner/file/mixed/cli/passphrase/aes/default",
                  id="V01", suite="storage")
    if backend == "luks1":
        parameters = recipe["parameters"]
        parameters["profile"]["backend"] = backend
        parameters["create_selection"] = "explicit-native-cli"
        parameters["create_profile"] = {"backend": backend, "cipher": "aes"}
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
