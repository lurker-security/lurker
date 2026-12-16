"""L08 file variants; device refusal remains a separate required case."""

from lurker_lab.suites.planning.catalog import DIMENSIONS, LINUX, assertion, key_for
from lurker_lab.suites.schema import case_key


FILESYSTEMS = ("apfs", "ufs2", "hammer2", "zfs")
REFUSAL = ("Login-user VeraCrypt cannot use APFS, HAMMER2, UFS2 or OpenZFS; "
           "the existing LKL helper has none of these drivers.")


def linux_create_policy_recipe(host, filesystem):
    if host not in LINUX or filesystem not in FILESYSTEMS:
        raise ValueError("L08 file refusal requires its Linux host and unsupported filesystem")
    dimensions = dict.fromkeys(DIMENSIONS, "none")
    dimensions.update(backend="veracrypt", filesystem=filesystem, role="container", source="file",
                      privilege="login-user", frontend="cli", credential="keyfile", cipher="aes",
                      variant="filesystem-refusal")
    key = "/".join((host, "L08", *(dimensions[name] for name in DIMENSIONS)))
    case_key(key)
    names = ("installed-artifact-match", "storage-inventory-readable", "fixture-ready",
             "refuse-terminal-protocol")
    assertions = [assertion(name) for name in names]
    assertions.append(assertion("refuse-exit", {"min": 1, "max": 255}, "integer-range"))
    assertions += [assertion(name) for name in ("refuse-diagnostic", "target-absent", "sentinel-unchanged",
                   "keyfile-unchanged", "sessions-absent", "installed-source-unchanged",
                   "native-inventory-restored", "cleanup-complete")]
    return {"schema": 1, "key": key, "id": "L08", "host": host, "suite": "platform",
            "operation": "linux-create-policy", "artifact_kind": "installed", "timeout_seconds": 300,
            "requires": [key_for(host, "B05")], "fixture": "private-files", "privilege": "login-user",
            "phase": "exercise", "cleanup": "private-files-removed",
            "parameters": {"filesystem": filesystem, "source": "file", "size_gb": "0.5",
                           "credential": "private-random-keyfile", "scope": "file-filesystem-refusal",
                           "device_case_included": False, "private_diagnostics": {"refuse": {"policy": REFUSAL}}},
            "assertions": assertions}
