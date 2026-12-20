"""Freeze the NetBSD N05 CryFS mapping workload."""

from lurker_lab.suites.planning.catalog import assertion, key_for


OPERATION = "netbsd-cryfs-mapping"


def netbsd_mapping_recipe():
    return {
        "schema": 1, "key": "netbsd/N05/cryfs/none/none/file-backed-dir/login-user/cli/passphrase/none/default",
        "id": "N05", "host": "netbsd", "suite": "platform", "operation": OPERATION, "artifact_kind": "installed",
        "timeout_seconds": 1200, "requires": [key_for("netbsd", "B05")], "fixture": "encrypted-directory",
        "privilege": "login-user", "phase": "exercise", "cleanup": "release-owned-storage",
        "parameters": {"backend": "cryfs", "mapping": "shared-writable", "wal_credit": False},
        "assertions": [assertion(name) for name in (
            "installed-artifact-match", "storage-inventory-readable", "cryfs-created", "cryfs-mounted",
            "cryfs-ordinary-io", "shared-writable-mapping-unsupported", "native-inventory-restored", "cleanup-complete",
        )],
    }
