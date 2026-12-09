"""Freeze L05 for the installed Linux LUKS2 file route."""

from .catalog import LINUX, assertion
from .schema import case_key
from .storage_recipe import storage_smoke_recipe


def linux_ufs2_namespace_recipe(host):
    if host not in LINUX:
        raise ValueError("L05 LUKS2 requires its assigned Linux host")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(
        key=f"{host}/L05/luks/ufs2/inner/file/mixed/cli/passphrase/aes/default",
        id="L05",
        suite="platform",
        operation="linux-ufs2-namespace",
    )
    case_key(recipe["key"])
    recipe["parameters"].update(create_selection="explicit-native-cli", filesystem_option="ufs2",
                                driver_capability="host.linux-ufs2")
    recipe["parameters"]["profile"].update(filesystem="ufs2", native_filesystem="fuse-ufs")
    steps = []
    for step in recipe["assertions"]:
        steps.append(step)
        label = step["id"]
        if label == "installed-artifact-match":
            steps.extend(assertion(name) for name in ("corrected-ufs2-driver-match", "ufs-formatter-ready"))
        elif label == "namespace-phase-complete":
            steps.append(assertion("namespace-worker-exit", 0))
        elif label.startswith("close-") and label.endswith("-native-resources-released"):
            steps.append(assertion(label.removesuffix("-native-resources-released") + "-ufs2-driver-terminal"))
    recipe["assertions"] = steps
    return recipe
