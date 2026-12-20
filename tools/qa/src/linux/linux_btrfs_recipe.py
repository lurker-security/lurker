"""Freeze V01 for native Btrfs in regular LUKS or VeraCrypt files."""

from lurker_lab.suites.planning.catalog import LINUX, assertion
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


def linux_btrfs_lifecycle_recipe(host, identifier, *, backend):
    if host not in LINUX or backend not in ("luks", "luks1", "veracrypt"):
        raise ValueError("Btrfs storage requires an admitted format and native Linux host")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(key=f"{host}/{identifier}/{backend}/btrfs/inner/file/mixed/cli/passphrase/aes/default",
                  id=identifier, suite="storage")
    if backend != "luks":
        parameters = recipe["parameters"]
        parameters["profile"]["backend"] = backend
        parameters["create_selection"] = "explicit-native-cli"
        parameters["create_profile"] = {"backend": backend, "cipher": "aes"}
    return recipe


def linux_btrfs_recipe(host, *, backend="luks"):
    recipe = linux_btrfs_lifecycle_recipe(host, "V01", backend=backend)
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
