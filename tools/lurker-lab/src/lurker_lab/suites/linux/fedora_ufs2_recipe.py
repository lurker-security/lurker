"""Freeze the Fedora RPM's writable UFS2 namespace case."""

from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


def fedora_ufs2_recipe():
    recipe = storage_smoke_recipe("fedora", "S03")
    recipe.update(
        key="fedora/D04/luks/ufs2/container/file/mixed/cli/passphrase/aes/default",
        id="D04",
        suite="platform",
        operation="fedora-ufs2-namespace",
    )
    case_key(recipe["key"])
    parameters = recipe["parameters"]
    parameters.update(
        create_selection="explicit-native-cli",
        filesystem_option="ufs2",
        package_format="rpm",
        driver_capability="host.linux-ufs2",
    )
    parameters["profile"].update(filesystem="ufs2", native_filesystem="fuse-ufs")

    steps = []
    for step in recipe["assertions"]:
        steps.append(step)
        if step["id"] == "installed-artifact-match":
            steps.append(assertion("installed-rpm-match"))
            steps.append(assertion("corrected-ufs2-driver-match"))
            steps.append(assertion("ufs-formatter-ready"))
        elif step["id"] == "namespace-phase-complete":
            steps.append(assertion("namespace-worker-exit", 0))
    recipe["assertions"] = steps
    return recipe
