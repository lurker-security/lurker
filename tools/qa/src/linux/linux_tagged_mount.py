"""L06 recipe and admission for two installed, case-owned LUKS2 sources."""

import json
import os
from pathlib import Path
import platform
import sys

from lurker_lab.common.records import sha256_file
from lurker_lab.common.recipes.component_proof import trusted_path
from lurker_lab.suites.planning.catalog import DIMENSIONS, LINUX, assertion, key_for
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_tagged_mount_control import STEPS
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, grant_directories
from lurker_lab.suites.schema import case_key


def tagged_mount_recipe(host):
    if host not in LINUX:
        raise ValueError("L06 requires a native Linux host")
    dimensions = dict.fromkeys(DIMENSIONS, "none")
    dimensions.update(backend="luks", filesystem="ext4", role="container", source="file",
                      privilege="privileged", frontend="cli", credential="keyfile", cipher="aes",
                      variant="tagged-source-close")
    key = "/".join((host, "L06", *(dimensions[name] for name in DIMENSIONS)))
    case_key(key)
    names = ("installed-artifact-match", *STEPS, "installed-source-unchanged", "cleanup-complete")
    return {"schema": 1, "key": key, "id": "L06", "host": host, "suite": "platform",
            "operation": "linux-tagged-mount", "artifact_kind": "installed", "timeout_seconds": 1800,
            "requires": [key_for(host, "B05")], "fixture": "private-files", "privilege": "login-user",
            "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": {"filesystem": "ext4", "source": "two-regular-files", "backend": "luks"},
            "assertions": [assertion(name) for name in names]}


def tagged_mount(case, inputs, identity, state):
    expected = tagged_mount_recipe(identity.host_id)
    if (platform.system() != "Linux" or identity.system != "Linux" or os.getuid() != os.geteuid()
            or os.getuid() != identity.uid or os.getuid() == 0 or case.recipe != expected
            or case.planned["key"] != expected["key"] or case.retained or case.status != "PASS"):
        raise ValueError("tagged LUKS test requires its frozen Linux login-user recipe")
    case.guard()
    archive = inputs.tools_archive
    if archive is None or sha256_file(archive) != inputs.tools_sha256:
        raise ValueError("tagged LUKS runner differs from the frozen suite archive")
    if not all(Path(name).is_char_device() for name in ("/dev/loop-control", "/dev/mapper/control")):
        case.block("setup", {"capability": "native-loop-and-mapper-controls"})
    losetup = next((path for path in map(Path, ("/usr/bin/losetup", "/usr/sbin/losetup", "/sbin/losetup"))
                   if path.is_file() and os.access(path, os.X_OK)), None)
    if losetup is None:
        case.block("setup", {"capability": "losetup", "reason": "native loop inventory unavailable"})
    try:
        trusted_path(losetup)
        trusted_path(identity.sudo)
    except (OSError, ValueError):
        case.block("setup", {"capability": "native-loop-inventory", "reason": "inspection paths are not administrator-owned"})
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    [payload] = grant_directories(case, "payload")
    result = {}
    case.cleanup = "unknown"
    try:
        runner = ("import sys;sys.path.insert(0,sys.argv.pop(1));"
                  "from lurker_lab.suites.linux.linux_tagged_mount_control import main;main()")
        argv = [sys.executable, "-I", "-S", "-B", "-c", runner, str(archive), binary, identity.sudo, str(losetup),
                str(payload), environment["TMPDIR"], case.prefix[:16]]
        operation = case.operation("native-tagged-mount", argv, case.work, environment)
        if operation["status"] == "completed" and operation["exit"] == 0:
            try:
                with Path(operation["log"]).open("rb") as stream:
                    result = json.loads(stream.read(16384))
            except (OSError, ValueError):
                pass
        facts = result.get("facts") if isinstance(result, dict) else None
        timeouts = result.get("timeouts", {}) if isinstance(result, dict) else {}
        for identifier in STEPS:
            passed = isinstance(facts, dict) and facts.get(identifier) is True
            if not passed and timeouts:
                case.add_evidence("tagged-mount-timeouts", timeouts)
            case.check(identifier, passed, log=operation["published_log"],
                       failure_reason="timeout" if timeouts else "assertion")
        match = installed_package_unchanged(state)
        case.add_evidence("installed-source-final", match)
        case.check("installed-source-unchanged", match.get("bytes_match") is True and match.get("admin_owned") is True)
    finally:
        released = isinstance(result, dict) and result.get("cleanup_allowed") is True
        cleanup = cleanup_private_trees(case) if released else {"clean": False, "problem": "tagged-native-resources-unverified"}
        case.add_evidence("tagged-mount-cleanup", cleanup)
        case.cleanup = "clean" if cleanup["clean"] else "retained"
        if not cleanup["clean"] and not case.retained:
            case.retained.append({"kind": "tagged-mount-fixture", "operation": str(case.work), "reason": "protocol"})
    case.check("cleanup-complete", cleanup["clean"])
