"""Frozen OpenBSD O04 authorization and caller access checks."""

from lurker_lab.suites.planning.catalog import assertion, key_for


OPERATION = "openbsd-cryfs-authorization"


def openbsd_cryfs_recipe():
    return {
        "schema": 1, "key": "openbsd/O04/cryfs/none/none/file-backed-dir/mixed/helper/passphrase/none/default",
        "id": "O04", "host": "openbsd", "suite": "platform", "operation": OPERATION,
        "artifact_kind": "installed", "timeout_seconds": 900, "requires": [key_for("openbsd", "B05")],
        "fixture": "encrypted-directory", "privilege": "mixed", "phase": "exercise",
        "cleanup": "release-owned-storage",
        "parameters": {"backend": "cryfs", "foreign_account": "nobody", "confinement": "locked-unveil"},
        "assertions": [assertion(name) for name in (
            "installed-artifact-match", "installed-helper-admitted", "storage-inventory-readable",
            "native-cryfs-authorization", "installed-source-unchanged", "native-inventory-restored", "cleanup-complete",
        )],
    }
