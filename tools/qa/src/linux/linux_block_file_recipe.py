"""Freeze native Linux regular-file lifecycles for selected filesystems."""

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.planning.catalog import LINUX, assertion
from .linux_plain_btrfs import plain_tool
from .linux_state import linux_mount_type
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


def linux_block_file_recipe(host, filesystem, *, backend="luks"):
    if host not in LINUX or filesystem not in ("ext4", "xfs", "exfat", "fat32", "hammer2", "zfs", "apfs") or backend not in ("luks", "luks1", "veracrypt"):
        raise ValueError("V01 requires an admitted Linux native file filesystem")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(key=f"{host}/V01/{backend}/{filesystem}/inner/file/mixed/cli/passphrase/aes/default",
                  id="V01", suite="storage")
    parameters = recipe["parameters"]
    parameters.update(create_selection="explicit-native-cli", filesystem_option=filesystem)
    parameters["profile"].update(filesystem=filesystem, native_filesystem=linux_mount_type(filesystem))
    if backend != "luks":
        parameters["profile"]["backend"] = backend
        parameters["create_profile"] = {"backend": backend, "cipher": "aes"}
    checks = recipe["assertions"]
    if filesystem == 'hammer2':
        checks.insert(1, assertion('hammer2-formatter-ready'))
    if filesystem == 'zfs':
        checks.insert(1, assertion('native-openzfs-tools-ready'))
    if filesystem == 'apfs':
        checks.insert(1, assertion('apfs-formatter-ready'))
    after_payload = next(index + 1 for index, check in enumerate(checks) if check["id"] == "payload-verify-source-chain-stable")
    checks[after_payload:after_payload] = [
        assertion(f"reopened-{filesystem}-owner-access"),
        assertion(f"reopened-{filesystem}-unrelated-access-denied"),
        assertion(f"{filesystem}-feature-observations-recorded"),
    ]
    return recipe


def require_fat_formatter(case, filesystem='exfat'):
    tool = 'mkfs.fat' if filesystem == 'fat32' else 'mkfs.exfat'
    try:
        path = plain_tool(tool)
        observed = {'path': path, 'sha256': sha256_file(path)}
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'tool.' + tool, 'problem': str(error)})
    case.add_evidence(f'native-{filesystem}-formatter', observed)


def require_hammer2_formatter(case):
    try:
        path = plain_tool('newfs_hammer2')
        observed = {'path': path, 'sha256': sha256_file(path)}
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'tool.newfs_hammer2', 'problem': str(error)})
    case.add_evidence('hammer2-formatter', observed)
    case.check('hammer2-formatter-ready', True)


def require_apfs_formatter(case):
    try:
        path = plain_tool('mkapfs')
        observed = {'path': path, 'sha256': sha256_file(path)}
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'tool.mkapfs', 'problem': str(error)})
    case.add_evidence('apfs-formatter', observed)
    case.check('apfs-formatter-ready', True)
