"""Run the installed CLI through the existing profile and descriptor scripts."""

import os
from pathlib import Path
import pwd
import re
import shutil

from lurker_lab.common.records import bounded_regular_file, sha256_file
from lurker_lab.suites.bundles import load_json
from .campaign_assets import protected_program, script_bytes, stage_scripts
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from .conformance_campaign import DESCRIPTOR, conformance_recipe, proof_matches
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.storage.storage_inventory import capture_storage


def system_python(host):
    if host == "openbsd":
        from lurker_lab.common.openbsd_guard import administrator_python
    elif host == "netbsd":
        from lurker_lab.suites.netbsd.netbsd_guard import administrator_python
    elif host in {"freebsd", "dragonflybsd"}:
        from lurker_lab.suites.packages.pkg_program import administrator_python
    else:
        raise ValueError("No administrator campaign interpreter on this platform")
    return administrator_python()


def campaign_args(case, inputs, identity, cli, env):
    admin = case.recipe["privilege"] != "login-user"
    scripts = {}
    extra = []
    if identity.host_id == "openbsd":
        scripts.update(script_bytes(inputs, "openbsd-platform", ("test-openbsd-raid1c.py",)))
        if case.recipe["operation"] == DESCRIPTOR:
            extra.append("--descriptor-recovery")
        else:
            extra.extend(["--owner-user", pwd.getpwuid(identity.uid).pw_name])
    else:
        extra.extend(["--backend", case.recipe["parameters"]["backend"]])
    browser_sha = None
    if case.recipe["operation"] == "firefox":
        browser = shutil.which("firefox", path=env["PATH"]) or shutil.which("firefox-esr", path=env["PATH"])
        if not browser or not Path(browser).is_absolute():
            case.block("setup", {"capability": "firefox-headless", "path": env["PATH"]})
        if admin:
            browser, browser_sha = administrator_file(browser)
        else:
            browser_sha = sha256_file(Path(browser).resolve(strict=True))
        extra.extend(["--firefox", browser])
    if admin:
        scripts.update(script_bytes(inputs, "dragonfly-platform", ("test-backends.py",)))
        program, control = protected_program(identity.sudo, system_python(identity.host_id), scripts)
    else:
        script = stage_scripts(inputs, case.work, "dragonfly-platform", ("test-backends.py",))
        program, control = [inputs.tools["python"], "-ISB", str(script)], None
    scratch = "/tmp" if admin else inputs.environment["TMPDIR"]
    return [*program, "--worker-report", "--binary", cli, "--commit", inputs.product["commit"],
            "--root", scratch, *extra], browser_sha, control


def check_steps(case, report, detail):
    expected = case.recipe["parameters"]["steps"]
    actual = report["cases"]
    for index, name in enumerate(expected):
        if index >= len(actual) or actual[index]["name"] != name or actual[index]["status"] not in ("passed", "failed"):
            raise ValueError("native campaign omitted or reordered a required step")
        case.check(name, actual[index]["status"] == "passed", **detail)
    if len(actual) != len(expected):
        raise ValueError("unexpected extra campaign step")


def run_conformance(case, context):
    case.guard()
    identity, inputs, state = context["identity"], context["inputs"], context["state"]
    operation = case.recipe["operation"]
    if (case.recipe != conformance_recipe(identity.host_id, operation)
            or not 0 < identity.uid == os.getuid() == os.geteuid()):
        raise ValueError("campaign requires the assigned login user and frozen recipe")
    cli = installed_candidate(case, state)
    cli_sha = state["installed"]["files"][cli.lstrip("/")]["sha256"]
    commit = inputs.product["commit"]
    if not re.fullmatch("[0-9a-f]{40}", commit or ""):
        case.block("setup", {"capability": "installed-package-revision"})
    env = private_environment(case, inputs)
    argv, browser_sha, control = campaign_args(case, inputs, identity, cli, env)
    _, before = capture_storage(case, inputs, identity, env, "campaign-before")
    if case.retained:
        case.check("storage-inventory-readable", False, failure_reason="timeout")
    if before.get("valid") is not True:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", True)
    case.cleanup = "unknown"
    report = {}
    try:
        command = case.operation("campaign", argv, case.work, env, timeout_seconds=5000, control_input=control)
        detail = dict(argv=argv, exit_value=command["exit"], duration_ms=command["duration_ms"], log=command["published_log"])
        if case.retained or command["status"] == "timeout":
            case.check(case.recipe["parameters"]["steps"][0], False, failure_reason="timeout", **detail)
        report = load_json(bounded_regular_file(command["log"], 32 * 1024**2))
        if not isinstance(report, dict):
            raise ValueError("invalid campaign output")
        if command["exit"] == 2 and report.get("status") == "blocked":
            case.cleanup = "not-needed"
            case.block("setup", {"capability": operation, "problem": report["diagnostic"]})
        case.add_evidence("campaign-result", {key: value for key, value in report.items() if key != "logs"})
        proof = proof_matches(report, case.recipe, commit, cli_sha, identity.uid, browser_sha)
        check_steps(case, report, detail)
        case.check("campaign-evidence", proof and command["exit"] == 0 and report["status"] == "passed")
        installed = installed_package_unchanged(state)
        case.add_evidence("campaign-installed-final", installed)
        case.check("installed-source-unchanged", installed.get("bytes_match") is True and installed.get("admin_owned") is True)
    finally:
        if not case.retained and case.status != "BLOCKED":
            _, after = capture_storage(case, inputs, identity, env, "campaign-after", cleanup=True)
            closed = (isinstance(report, dict) and report.get("mount_present") is False
                      and not report.get("cleanup_diagnostic") and not report.get("cleanup_errors"))
            case.cleanup = "clean" if before == after and closed and not case.retained else "retained"
            if case.cleanup == "retained":
                case.retained.append({"kind": operation, "operation": str(case.work), "reason": "protocol"})
    case.check("native-inventory-restored", before == after)
    case.check("cleanup-complete", case.cleanup == "clean")
