"""Freeze the native NetBSD CGD metadata qualification case."""

from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.storage.storage_commands import default_storage_profile
from lurker_lab.suites.storage.storage_recipe import storage_command_assertions


OPERATION = "netbsd-cgd-metadata"
SIDECAR_FIELDS = {
    "backend": "cgd",
    "cipher": "aes-xts",
    "key_bits": 512,
    "iv_method": "encblkno1",
    "verification": "ffs",
    "kdf": "argon2id",
    "kdf_version": 19,
    "iterations": 3,
    "memory_kib": 262144,
    "parallelism": 2,
    "salt_bits": 128,
}


def netbsd_cgd_metadata_recipe():
    checks = [assertion(name) for name in ("installed-artifact-match", "storage-inventory-readable", "source-parent-admitted")]
    checks.extend(storage_command_assertions("cli", "create"))
    checks.extend((assertion("created-source-owned"), assertion("cgd-sidecar-bound")))
    checks.extend(assertion("cgd-" + name.replace("_", "-"), expected) for name, expected in SIDECAR_FIELDS.items())
    checks.extend(assertion(name) for name in ("closed-source-release", "cgd-metadata-dump", "cgd-metadata-backup",
                                              "cgd-private-backup", "cgd-backup-check", "installed-source-unchanged",
                                              "native-inventory-restored", "cleanup-complete"))
    return {
        "schema": 1, "key": "netbsd/V09/cgd/ufs2/inner/file/mixed/cli/passphrase/aes/default",
        "id": "V09", "host": "netbsd", "suite": "storage", "operation": OPERATION, "artifact_kind": "installed",
        "timeout_seconds": 900, "requires": [key_for("netbsd", "B05")], "fixture": "encrypted-file",
        "privilege": "mixed", "phase": "exercise", "cleanup": "release-owned-storage",
        "parameters": {
            "profile": default_storage_profile("netbsd"), "frontend": "cli", "filesystem_option": None,
            "private_diagnostics": {
                "cgd-metadata-dump": {
                    "method": '"method":"cgd"', "cipher": '"algorithm":"aes-xts"', "length": '"keylength":"512"',
                    "iv": '"iv-method":"encblkno1"', "verifier": '"verify_method":"ffs"', "kdf": '"keygen":"argon2id"',
                    "unverified": '"verified":false',
                },
                "cgd-metadata-backup": {"saved": {"line": "Saved private recovery metadata."}},
                "cgd-backup-check": {"match": "Current metadata: identical. Credentials unverified."},
            },
        },
        "assertions": checks,
    }
