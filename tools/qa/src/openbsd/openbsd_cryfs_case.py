"""Run the admitted OpenBSD CryFS check under the native case deadline."""

import os
from pathlib import Path
import platform
import pwd
import re

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.installed_helper import installed_helper, installed_package_unchanged
from .openbsd_cryfs_authorization import confined_engine
from .openbsd_cryfs_recipe import openbsd_cryfs_recipe
from lurker_lab.suites.storage.storage_inventory import capture_storage


LAUNCH = ("import sys; sys.path.insert(0, sys.argv.pop(1)); "
          "from lurker_lab.suites.openbsd.openbsd_cryfs_authorization import main; raise SystemExit(main())")


def authorization_accepted(report, product_commit, helper_digest, uid, gid, other_uid):
    try:
        if (report["commit"] != product_commit or report["helper_sha256"] != helper_digest
                or report["status"] != "passed" or report["cleanup"] != "closed-fixture-removed"
                or re.fullmatch(r"/srv/build/lurker/workspace/test/lurker-cryfs-auth-[a-z0-9_]+", report["fixture"]) is None
                or json_bytes(report["vault"]) != json_bytes({"uid": uid, "gid": gid, "mode": "0700"})
                or other_uid in {0, uid}
                or json_bytes(report["access"]) != json_bytes({
                    "uid": other_uid, "public_read_passed": True, "plaintext_read_denied": True,
                })):
            return False
        engine = report["engine"]
        pid = engine["pid"]
        if type(pid) is not int or pid <= 0:
            return False
        observation = f"{pid} {engine['uid']} {engine['state']} {engine['name']}".encode("ascii")
        return json_bytes(engine) == json_bytes(confined_engine(observation, pid, uid))
    except (KeyError, TypeError, ValueError):
        return False


def openbsd_cryfs_case(case, inputs, identity, state):
    expected = openbsd_cryfs_recipe()
    case.guard()
    if (identity.host_id != "openbsd" or identity.system != "OpenBSD" or platform.system() != "OpenBSD"
            or identity.uid <= 0 or os.geteuid() != identity.uid or os.getuid() != identity.uid
            or json_bytes(case.recipe) != json_bytes(expected) or case.planned["key"] != expected["key"]):
        raise ValueError("OpenBSD CryFS authorization requires its assigned native login-user recipe")
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("OpenBSD authorization check differs from its frozen suite archive")
    try:
        other_uid = pwd.getpwnam(expected["parameters"]["foreign_account"]).pw_uid
    except KeyError:
        other_uid = 0
    if other_uid in {0, identity.uid}:
        case.block("setup", {"capability": "distinct-native-nobody-account"})
    helper = installed_helper(case, state)
    helper_digest = state["installed"]["files"][helper.lstrip("/")]["sha256"]
    environment = private_environment(case, inputs)
    _, before = capture_storage(case, inputs, identity, environment, "storage-before")
    if case.retained:
        case.check("storage-inventory-readable", False, failure_reason="timeout")
    if before.get("valid") is not True:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", True)
    report, after = {}, {}
    case.cleanup = "unknown"
    try:
        argv = [inputs.tools["python"], "-I", "-S", "-B", "-c", LAUNCH, str(inputs.tools_archive),
                "--commit", inputs.product["commit"], "--helper-sha256", helper_digest]
        result = case.operation("cryfs-authorization", argv, case.work, environment)
        try:
            with Path(result["log"]).open("rb") as stream:
                output = stream.read(65537)
            value = load_json(output) if len(output) <= 65536 else None
            if isinstance(value, dict):
                report = value
        except (OSError, ValueError, UnicodeError):
            pass
        case.add_evidence("cryfs-authorization-result", report)
        valid = result["exit"] == 0 and not case.retained and authorization_accepted(
            report, inputs.product["commit"], helper_digest, identity.uid, os.getgid(), other_uid,
        )
        case.check("native-cryfs-authorization", valid, argv=result["argv"], exit_value=result["exit"],
                   duration_ms=result["duration_ms"], log=result["published_log"])
        installed = installed_package_unchanged(state)
        case.add_evidence("installed-source-final", installed)
        case.check("installed-source-unchanged", installed.get("bytes_match") is True
                   and installed.get("admin_owned") is True)
    finally:
        if report.get("cleanup") in {"closed-fixture-kept", "closed-fixture-removed"} and not case.retained:
            _, after = capture_storage(case, inputs, identity, environment, "storage-after", cleanup=True)
        clean = after.get("valid") is True and after == before and not case.retained
        case.cleanup = "clean" if clean else "retained"
        if not clean:
            case.retained.append({"kind": "openbsd-cryfs-fixture", "operation": str(case.work), "reason": "protocol"})
    case.check("native-inventory-restored", clean)
    case.check("cleanup-complete", case.cleanup == "clean")
