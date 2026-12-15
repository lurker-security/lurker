"""Freeze installed Linux encrypted file cases with a native UFS2 payload."""

from lurker_lab.suites.planning.catalog import LINUX, assertion
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


def linux_ufs2_namespace_recipe(host, identifier='L05', *, backend='luks'):
    if host not in LINUX:
        raise ValueError('The UFS2 route requires its assigned Linux host')
    if (identifier, backend) not in {('L05', 'luks'), ('V01', 'luks'), ('V01', 'luks1'), ('V01', 'veracrypt')}:
        raise ValueError('The UFS2 route requires its assigned format and case identifier')
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(
        key=f'{host}/{identifier}/{backend}/ufs2/inner/file/mixed/cli/passphrase/aes/default',
        id=identifier,
        suite='storage' if identifier == 'V01' else 'platform',
        operation="linux-ufs2-namespace",
    )
    case_key(recipe["key"])
    recipe["parameters"].update(create_selection="explicit-native-cli", filesystem_option="ufs2",
                                driver_capability="host.linux-ufs2")
    recipe['parameters']['profile'].update(backend=backend, filesystem='ufs2', native_filesystem='fuse-ufs')
    if backend in ('luks1', 'veracrypt'):
        recipe['parameters']['create_profile'] = {'backend': backend, 'cipher': 'aes'}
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
