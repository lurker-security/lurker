"""Run the L01 header controls against the admitted installed CLI."""

from importlib.resources import files
import json
import os
from pathlib import Path
import platform
import sys

from lurker_lab.common.recipes.component_proof import trusted_path
from . import linux_keyslot_control
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_keyslots_recipe import linux_keyslots_recipe
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees


def linux_keyslots(case, inputs, identity, state):
    expected = linux_keyslots_recipe(identity.host_id, case.recipe["parameters"]["backend"])
    if (platform.system() != "Linux" or identity.system != "Linux" or os.getuid() != os.geteuid()
            or os.getuid() != identity.uid or os.getuid() == 0 or case.recipe != expected
            or case.planned["key"] != expected["key"] or case.retained or case.status != "PASS"):
        raise ValueError("keyslot controls require their frozen native login-user recipe")
    case.guard()
    cryptsetup = next((path for path in map(Path, ("/usr/bin/cryptsetup", "/usr/sbin/cryptsetup", "/sbin/cryptsetup"))
                       if path.is_file() and os.access(path, os.X_OK)), None)
    if cryptsetup is None:
        case.block("setup", {"capability": "cryptsetup", "reason": "native tool unavailable"})
    trusted_path(cryptsetup)
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    payload = case.work / "payload"
    payload.mkdir(mode=0o700)
    case.cleanup = "unknown"
    try:
        runner = files("lurker_lab.suites.linux").joinpath("linux_keyslot_control.py").read_text(encoding="utf-8")
        argv = [sys.executable, "-I", "-S", "-B", "-c", runner, binary, str(cryptsetup), str(payload),
                str(expected["parameters"]["format_version"])]
        observation = case.operation("native-keyslots", argv, case.work, environment)
        facts = {}
        if observation["status"] == "completed" and observation["exit"] == 0:
            try:
                with Path(observation["log"]).open("rb") as stream:
                    facts = json.loads(stream.read(16384))
            except (ValueError, OSError):
                pass
        for identifier in linux_keyslot_control.STEPS:
            case.check(identifier, isinstance(facts, dict) and facts.get(identifier) is True,
                       log=observation["published_log"])
        match = installed_package_unchanged(state)
        case.add_evidence("installed-source-final", match)
        case.check("installed-source-unchanged", match.get("bytes_match") is True and match.get("admin_owned") is True)
    finally:
        cleanup = cleanup_private_trees(case)
        case.add_evidence("keyslot-control-cleanup", cleanup)
        case.cleanup = "clean" if cleanup["clean"] else "retained"
    case.check("cleanup-complete", cleanup["clean"])
