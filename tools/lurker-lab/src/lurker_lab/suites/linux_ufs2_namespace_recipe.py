"""Freeze L05 for the installed Linux LUKS2 file route."""

from .catalog import LINUX, assertion
from .schema import case_key
from .storage_recipe import storage_smoke_recipe


def linux_ufs2_namespace_recipe(host, identifier='L05'):
    if host not in LINUX:
        raise ValueError('The LUKS2 UFS2 route requires its assigned Linux host')
    if identifier not in {'L05', 'V01'}:
        raise ValueError('The LUKS2 UFS2 route requires its assigned case identifier')
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(
        key=f'{host}/{identifier}/luks/ufs2/inner/file/mixed/cli/passphrase/aes/default',
        id=identifier,
        suite='storage' if identifier == 'V01' else 'platform',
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
        elif identifier == 'V01' and label == 'payload-verify-source-chain-stable':
            steps.extend(assertion(name) for name in ('reopened-ufs2-owner-access', 'reopened-ufs2-unrelated-access-denied',
                                                       'ufs2-feature-observations-recorded'))
        elif label.startswith("close-") and label.endswith("-native-resources-released"):
            steps.append(assertion(label.removesuffix("-native-resources-released") + "-ufs2-driver-terminal"))
    recipe["assertions"] = steps
    return recipe
