"""Freeze the independently verifiable L01 regular-file header controls."""

from lurker_lab.suites.planning.catalog import DIMENSIONS, LINUX, assertion, key_for
from .linux_keyslot_control import STEPS
from lurker_lab.suites.schema import case_key


def linux_keyslots_recipe(host, backend):
    if host not in LINUX or backend not in {"luks1", "luks"}:
        raise ValueError("L01 keyslot controls require a Linux host and LUKS backend")
    dimensions = dict.fromkeys(DIMENSIONS, "none")
    dimensions.update(backend=backend, role="container", source="file", privilege="login-user", frontend="cli",
                      credential="keyfile", cipher="aes", variant="file-header-controls")
    key = "/".join((host, "L01", *(dimensions[name] for name in DIMENSIONS)))
    case_key(key)
    names = ("installed-artifact-match", *STEPS, "installed-source-unchanged", "cleanup-complete")
    return {"schema": 1, "key": key, "id": "L01", "host": host, "suite": "platform",
            "operation": "linux-keyslots", "artifact_kind": "installed", "timeout_seconds": 1200,
            "requires": [key_for(host, "B05")], "fixture": "private-files", "privilege": "login-user",
            "phase": "exercise", "cleanup": "private-files-removed",
            "parameters": {"backend": backend, "format_version": 1 if backend == "luks1" else 2,
                           "scope": "header and volume-key authentication without a mounted filesystem"},
            "assertions": [assertion(name) for name in names]}
