"""Freeze Linux ext4, XFS, exFAT and HAMMER2 regular-file lifecycles."""

from pathlib import Path
import shutil

from lurker_lab.common.records import sha256_file
from lurker_lab.environment.protected_install import trusted_path
from .catalog import LINUX, assertion
from .linux_plain_btrfs import plain_tool
from .storage_recipe import storage_smoke_recipe


def linux_block_file_recipe(host, filesystem, *, backend="luks"):
    if host not in LINUX or filesystem not in ("ext4", "xfs", "exfat", "hammer2") or backend not in ("luks", "luks1", "veracrypt"):
        raise ValueError("V01 requires an admitted Linux native file filesystem")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(key=f"{host}/V01/{backend}/{filesystem}/inner/file/mixed/cli/passphrase/aes/default",
                  id="V01", suite="storage")
    parameters = recipe["parameters"]
    parameters.update(create_selection="explicit-native-cli", filesystem_option=filesystem)
    parameters["profile"].update(filesystem=filesystem, native_filesystem=filesystem)
    if backend != "luks":
        parameters["profile"]["backend"] = backend
        parameters["create_profile"] = {"backend": backend, "cipher": "aes"}
    checks = recipe["assertions"]
    if filesystem == 'hammer2':
        checks.insert(1, assertion('hammer2-formatter-ready'))
    after_payload = next(index + 1 for index, check in enumerate(checks) if check["id"] == "payload-verify-source-chain-stable")
    checks[after_payload:after_payload] = [
        assertion(f"reopened-{filesystem}-owner-access"),
        assertion(f"reopened-{filesystem}-unrelated-access-denied"),
        assertion(f"{filesystem}-feature-observations-recorded"),
    ]
    return recipe


def require_exfat_formatter(case):
    try:
        path = plain_tool('mkfs.exfat')
        observed = {'path': path, 'sha256': sha256_file(path)}
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'tool.mkfs.exfat', 'problem': str(error)})
    case.add_evidence('native-exfat-formatter', observed)


def require_hammer2_formatter(case):
    path = shutil.which('newfs_hammer2', path='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
    try:
        if path is None:
            raise ValueError('newfs_hammer2 is absent from the native system paths')
        trusted_path(Path(path))
        observed = {'path': path, 'sha256': sha256_file(path)}
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'tool.newfs_hammer2', 'problem': str(error)})
    case.add_evidence('hammer2-formatter', observed)
    case.check('hammer2-formatter-ready', True)
