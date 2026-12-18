"""Exercise native OpenBSD package trust without installing the candidate."""

from hashlib import sha256
import os
from pathlib import Path
import re
import shutil

from lurker_lab.common.records import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.openbsd_guard import administrator_python
from lurker_lab.suites.campaigns.campaign_assets import protected_program, script_bytes
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.portable import inspect_assignment, verify_file


SCRIPTS = ("test-openbsd-package-signatures.py", "test-release-signatures.py", "release-signatures.py")
EXITS = {"key": 0, "sign": 0, "packages-before": 0, "untrusted": 1, "trusted": 0,
         "modified": 1, "intact-signature": 0, "modified-signature": 4, "trusted-original": 0, "packages-after": 0}


def signature_recipe():
    return {"schema": 1, "id": "C03", "host": "openbsd", "operation": "signatures",
            "key": "openbsd/C03/none/none/none/package/mixed/cli/none/none/native-signatures",
            "suite": "platform", "artifact_kind": "package", "timeout_seconds": 2100, "requires": [],
            "fixture": "disposable-signer", "privilege": "mixed", "phase": "exercise",
            "cleanup": "remove-temporary-signer", "parameters": {},
            "assertions": [assertion(name) for name in ("native-signature-policy", "package-inventory-unchanged",
                                                        "cleanup-complete")]}


def verify_signature_result(report, package):
    commands = report["commands"]
    accepted = (report["status"] == "PASS" and report["package"] == Path(package["path"]).name
                and report["input_sha256"] == package["sha256"] and report["exits"] == EXITS
                and re.fullmatch("[a-f0-9]{64}", report["signed_sha256"]) is not None
                and all(commands[name + ".exit"] == str(code) + "\n" for name, code in EXITS.items())
                and "/etc/signify/lurker-qa-" in commands["untrusted.stderr"]
                and "signature mismatch" in commands["modified-signature.stderr"])
    unchanged = (accepted and commands["packages-before.stdout"] == commands["packages-after.stdout"]
                 and sha256(commands["packages-before.stdout"].encode()).hexdigest() == report["package_list_sha256"])
    return accepted, unchanged


def run_signature(case, context):
    case.guard()
    identity, inputs, record = context["identity"], context["inputs"], context["assignment"]
    if case.recipe != signature_recipe() or identity.host_id != "openbsd":
        raise ValueError("native package signature campaign requires its frozen OpenBSD recipe")
    if "problem" in record:
        case.block("setup", {"capability": "assigned-package", **record})
    path = Path(context["packages"]) / record["path"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*\.tgz", path.name):
        case.block("setup", {"capability": "native-signature-filename"})
    try:
        package = inspect_assignment(context["packages"], record, identity, case.work / "inspection")
    except (OSError, ValueError) as error:
        case.block("setup", {"capability": "native-package", "problem": str(error)})
    case.artifact_sha256 = record["sha256"]
    case.add_evidence("package-inventory", package)
    tools = ("/usr/bin/signify", "/usr/sbin/pkg_add", "/usr/sbin/pkg_info", "/usr/sbin/pkg_sign")
    missing = [name for name in tools if not os.access(name, os.X_OK)]
    if missing:
        case.block("setup", {"capability": "native-signature-commands", "missing": missing})
    needed = record["bytes"] * 5
    available = shutil.disk_usage("/tmp").free
    if available < needed:
        case.block("setup", {"capability": "signature-storage", "path": "/tmp", "required": needed, "available": available})
    scripts = dict(script_bytes(inputs, "signatures", SCRIPTS))
    argv, control = protected_program(identity.sudo, administrator_python(), scripts)
    argv.extend(["--worker", "--disposable", "--sha256", record["sha256"], str(path)])
    env = private_environment(case, inputs)
    case.cleanup = "unknown"
    result = case.operation("native-signatures", argv, case.work, env, timeout_seconds=2000, control_input=control)
    detail = dict(argv=argv, exit_value=result["exit"], duration_ms=result["duration_ms"], log=result["published_log"])
    if result["status"] == "timeout":
        case.check("native-signature-policy", False, failure_reason="timeout", **detail)
    report = load_json(bounded_regular_file(result["log"], 4 * 1024**2))
    if report.get("cleanup") == "clean":
        case.cleanup = "clean"
    if report["status"] == "ERROR":
        raise ValueError("native signing script did not complete")
    accepted, unchanged = verify_signature_result(report, package)
    case.check("native-signature-policy", accepted and result["exit"] == 0, **detail)
    verify_file(path, record)
    case.check("package-inventory-unchanged", unchanged)
    case.check("cleanup-complete", case.cleanup == "clean")
