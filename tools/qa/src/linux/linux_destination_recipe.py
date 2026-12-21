"""Freeze Linux V07 disk-file create refusals."""

from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for


LINUX_DESTINATION_ROUTES = (
    ("luks", "mixed"),
    ("luks1", "mixed"),
    ("veracrypt", "mixed"),
    ("veracrypt", "login-user"),
)
OPERATION = "linux-create-refusal"


def linux_destination_recipe(host, backend, privilege):
    if host not in LINUX or (backend, privilege) not in LINUX_DESTINATION_ROUTES:
        raise ValueError("V07 requires an admitted Linux disk-file create route")
    key = f"{host}/V07/{backend}/btrfs/inner/file/{privilege}/cli/passphrase/aes/default"
    diagnostic = "File exists. Use --force only for an intentional replacement."
    assertions = [assertion(name) for name in ("installed-artifact-match", "storage-inventory-readable",
                                              "fixture-ready", "refuse-terminal-protocol")]
    assertions.append(assertion("refuse-exit", 1))
    assertions.extend(assertion(name) for name in ("refuse-diagnostic", "destination-unchanged",
                      "native-inventory-restored", "no-active-create-lease", "installed-source-unchanged",
                      "cleanup-complete"))
    return {"schema": 1, "key": key, "id": "V07", "host": host, "suite": "storage", "operation": OPERATION,
            "artifact_kind": "installed", "timeout_seconds": 300, "requires": [key_for(host, "B05")],
            "fixture": "private-files", "privilege": privilege, "phase": "exercise", "cleanup": "private-files-removed",
            "parameters": {"backend": backend, "filesystem": "btrfs", "force": False,
                           "private_diagnostics": {"refuse": {"existing-destination": diagnostic}}},
            "assertions": assertions}
