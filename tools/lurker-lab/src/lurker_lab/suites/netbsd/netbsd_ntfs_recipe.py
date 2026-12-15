"""Freeze the installed NetBSD N03 CGD/NTFS access case."""

from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.storage.storage_commands import default_storage_profile
from lurker_lab.suites.storage.storage_recipe import storage_command_assertions


def netbsd_ntfs_recipe():
    assertions = [assertion(name) for name in ("installed-artifact-match", "ntfs-prerequisites-ready",
                                               "storage-inventory-readable", "fixture-admitted")]
    assertions += storage_command_assertions("cli", "create")
    assertions.append(assertion("source-and-disklabel-verifier-match"))
    assertions += storage_command_assertions("cli", "open-write")
    assertions += [assertion(name) for name in ("original-cgd-ntfs-mount", "ntfs-fixed-owner-mode",
                                               "ntfs-named-acl-unsupported")]
    assertions += storage_command_assertions("cli", "close-write")
    assertions += [assertion(name) for name in ("native-resources-released", "native-inventory-restored", "cleanup-complete")]
    profile = default_storage_profile("netbsd") | {"filesystem": "ntfs", "native_filesystem": "puffs|perfuse|fuseblk"}
    return {"schema": 1, "key": "netbsd/N03/cgd/ntfs/container/file/mixed/cli/passphrase/aes/default",
            "id": "N03", "host": "netbsd", "suite": "platform", "operation": "cli-storage", "artifact_kind": "installed",
            "timeout_seconds": 7200, "requires": [key_for("netbsd", "B05")], "fixture": "encrypted-file",
            "privilege": "mixed", "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": {"profile": profile, "frontend": "cli", "filesystem_option": "ntfs"}, "assertions": assertions}


def netbsd_cryfs_namespace_recipe():
    recipe = netbsd_ntfs_recipe()
    recipe.update(id="N04", key="netbsd/N04/cryfs/ntfs/backing/file-backed-dir/mixed/cli/passphrase/none/default")
    recipe["parameters"].update(inputs=storage_sources(), private_diagnostics={"first-backing-close": {"device-busy": "Device busy"}})
    assertions = recipe["assertions"]
    index = next(index for index, item in enumerate(assertions) if item["id"] == "storage-inventory-readable")
    assertions.insert(index, assertion("pinned-inputs-match"))
    index = next(index for index, item in enumerate(assertions) if item["id"] == "ntfs-fixed-owner-mode")
    end = next(index for index, item in enumerate(assertions) if item["id"] == "native-resources-released")
    assertions[index:end] = [assertion(name) for name in ("cryfs-backing-state-known", "cryfs-created-on-ntfs", "cryfs-mounted",
                                                          "cryfs-namespace", "cryfs-closed-before-backing",
                                                          "backing-close-installed-source", "first-normal-backing-close")]
    return recipe
