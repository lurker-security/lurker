"""Admit L02 against the installed package and a private regular file."""

from importlib.resources import files
import json
import os
from pathlib import Path
import platform
import sys

from lurker_lab.common.recipes.component_proof import trusted_path
from lurker_lab.suites.planning.catalog import DIMENSIONS, LINUX, assertion, key_for
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_login_mounts import LoginMounts
from .linux_cross_mode_control import STEPS
from .linux_cross_mode_lifecycle import exercise_lifecycle, lifecycle_recipes
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.schema import case_key


def cross_mode_recipe(host):
    if host not in LINUX:
        raise ValueError("L02 requires a native Linux host")
    dimensions = dict.fromkeys(DIMENSIONS, "none")
    dimensions.update(backend="veracrypt", filesystem="ext4", role="container", source="file",
                      privilege="mixed", frontend="cli", credential="keyfile", cipher="aes",
                      variant="cross-mode")
    key = "/".join((host, "L02", *(dimensions[name] for name in DIMENSIONS)))
    case_key(key)
    names = ("installed-artifact-match", *STEPS, "installed-source-unchanged", "cleanup-complete")
    return {"schema": 1, "key": key, "id": "L02", "host": host, "suite": "platform",
            "operation": "linux-cross-mode", "artifact_kind": "installed", "timeout_seconds": 1800,
            "requires": [key_for(host, "B05")], "fixture": "private-files", "privilege": "login-user",
            "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": {"filesystem": "ext4", "source": "regular-file", "backend": "veracrypt"},
            "assertions": [assertion(name) for name in names]}


def cross_mode_recipes(host):
    yield cross_mode_recipe(host)
    yield from lifecycle_recipes(host)


def cross_mode(case, inputs, identity, state, archive=None, owner=None):
    expected = cross_mode_recipe(identity.host_id)
    if (platform.system() != "Linux" or identity.system != "Linux" or os.getuid() != os.geteuid()
            or os.getuid() != identity.uid or os.getuid() == 0 or case.retained or case.status != "PASS"):
        raise ValueError("cross-mode test requires its native login-user recipe")
    case.guard()
    if case.recipe != expected:
        return exercise_lifecycle(case, inputs, identity, state, archive, owner)
    if case.planned["key"] != expected["key"]:
        raise ValueError("cross-mode race differs from its frozen key")
    losetup = next((path for path in map(Path, ("/usr/bin/losetup", "/usr/sbin/losetup", "/sbin/losetup"))
                   if path.is_file() and os.access(path, os.X_OK)), None)
    if losetup is None:
        case.block("setup", {"capability": "losetup", "reason": "native loop inventory unavailable"})
    try:
        trusted_path(losetup)
        trusted_path(identity.sudo)
    except (ValueError, OSError):
        case.block("setup", {"capability": "native-loop-inventory", "reason": "inspection paths are not administrator-owned"})
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    payload = case.work / "payload"
    payload.mkdir(mode=0o700)
    result = {}
    confined = identity.host_id == "ubuntu"
    parent = Path("/run/user") / str(identity.uid)
    if confined:
        try:
            LoginMounts.inspect(parent)
        except (OSError, ValueError):
            case.block("setup", {"capability": "private-login-runtime"})
    login = None
    case.cleanup = "unknown"
    try:
        if confined:
            login = LoginMounts(parent, case)
            login.initialize()
            environment = environment | {"TMPDIR": str(login.tmp)}
        runner = files("lurker_lab.suites.linux").joinpath("linux_cross_mode_control.py").read_text(encoding="utf-8")
        argv = [sys.executable, "-I", "-S", "-B", "-c", runner, binary, identity.sudo, str(losetup), str(payload),
                environment["TMPDIR"]]
        operation = case.operation("native-cross-mode", argv, case.work, environment)
        if operation["status"] == "completed" and operation["exit"] == 0:
            try:
                with Path(operation["log"]).open("rb") as stream:
                    result = json.loads(stream.read(16384))
            except (ValueError, OSError):
                pass
        facts = result.get("facts") if isinstance(result, dict) else None
        for identifier in STEPS:
            case.check(identifier, isinstance(facts, dict) and facts.get(identifier) is True,
                       log=operation["published_log"])
        match = installed_package_unchanged(state)
        case.add_evidence("installed-source-final", match)
        case.check("installed-source-unchanged", match.get("bytes_match") is True and match.get("admin_owned") is True)
    finally:
        released = isinstance(result, dict) and result.get("cleanup_allowed") is True
        if released and login is not None:
            try:
                login.release(payload / "volume.hc")
            except (OSError, ValueError):
                released = False
        cleanup = cleanup_private_trees(case) if released else {"clean": False, "problem": "cross-mode-resources-unverified"}
        case.add_evidence("cross-mode-cleanup", cleanup)
        case.cleanup = "clean" if cleanup["clean"] else "retained"
        if not cleanup["clean"] and not case.retained:
            case.retained.append({"kind": "cross-mode-fixture", "operation": str(case.work), "reason": "protocol"})
    case.check("cleanup-complete", cleanup["clean"])
