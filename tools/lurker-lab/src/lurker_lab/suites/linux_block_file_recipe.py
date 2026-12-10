"""Freeze Linux LUKS ext4, XFS and exFAT regular-file lifecycles."""

from .catalog import LINUX, assertion
from .storage_recipe import storage_smoke_recipe


def linux_block_file_recipe(host, filesystem, *, backend="luks"):
    if host not in LINUX or filesystem not in ("ext4", "xfs", "exfat") or backend not in ("luks", "luks1"):
        raise ValueError("V01 requires an admitted Linux native file filesystem")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(key=f"{host}/V01/{backend}/{filesystem}/inner/file/mixed/cli/passphrase/aes/default",
                  id="V01", suite="storage")
    parameters = recipe["parameters"]
    parameters.update(create_selection="explicit-native-cli", filesystem_option=filesystem)
    parameters["profile"].update(filesystem=filesystem, native_filesystem=filesystem)
    if backend == "luks1":
        parameters["profile"]["backend"] = backend
        parameters["create_profile"] = {"backend": backend, "cipher": "aes"}
    checks = recipe["assertions"]
    after_payload = next(index + 1 for index, check in enumerate(checks) if check["id"] == "payload-verify-source-chain-stable")
    checks[after_payload:after_payload] = [
        assertion(f"reopened-{filesystem}-owner-access"),
        assertion(f"reopened-{filesystem}-unrelated-access-denied"),
        assertion(f"{filesystem}-feature-observations-recorded"),
    ]
    return recipe
