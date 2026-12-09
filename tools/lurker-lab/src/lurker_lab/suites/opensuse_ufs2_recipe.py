"""Freeze the installed openSUSE RPM and writable UFS2 access case."""

from .catalog import assertion
from .schema import case_key
from .storage_recipe import storage_smoke_recipe


def opensuse_ufs2_recipe(host):
    if host != "opensuse":
        raise ValueError("D05 requires an assigned openSUSE host")
    recipe = storage_smoke_recipe(host, "S03")
    key = recipe["key"].replace("/S03/luks/btrfs/", "/D05/luks/ufs2/", 1)
    case_key(key)
    recipe.update(id="D05", suite="platform", key=key)
    parameters = recipe["parameters"]
    parameters["profile"].update(filesystem="ufs2", native_filesystem="fuse-ufs")
    parameters.update(create_selection="explicit-filesystem-cli", filesystem_option="ufs2")

    admission = (
        "leap-rpm-installed", "ufs-module-cohort-match", "corrected-ufs2-driver-match", "ufs-formatter-ready",
    )
    access = ("reopened-ufs2-owner-access", "reopened-ufs2-unrelated-access-denied")
    steps = recipe["assertions"]
    reopen = next(index for index, step in enumerate(steps)
                  if step["id"] == "payload-verify-source-chain-stable") + 1
    recipe["assertions"] = (
        [assertion(name) for name in admission]
        + steps[:reopen] + [assertion(name) for name in access] + steps[reopen:]
    )
    return recipe
