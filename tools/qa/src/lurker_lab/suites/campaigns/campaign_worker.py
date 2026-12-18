"""Execute one approved fault on a disposable native Linux target."""

import base64
import hashlib
import os
import platform
import pwd
import re
import shutil

from lurker_lab.common.records import bounded_regular_file, json_bytes
from lurker_lab.suites.linux.linux_guard import administrator_python
from .campaign_assets import script_bytes
from lurker_lab.suites.bundles import load_json
from .campaign_backing import mount_backing, release_backing
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.storage.storage_campaign import campaign_recipe, stage_campaign, verify_fault
from lurker_lab.suites.storage.storage_inventory import capture_storage


def prerequisites(case, campaign, commit):
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        case.block("setup", {"capability": "installed-package-revision"})
    names = ["mount", "umount"]
    if campaign == "io-error":
        names.extend(["dmsetup", "mkfs.ext4", "losetup", "dd"])
    commands = {name: shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin") for name in names}
    missing = sorted(name for name, path in commands.items() if not path)
    if missing:
        case.block("setup", {"capability": "storage-fault-commands", "missing": missing})
    return commands


# Do not execute the operator's Python or reopen login-writable scripts
# through sudo. Bind each asset to the same verified archive snapshot.
_IO_SCRIPTS = ('test-folder-io-error.py', 'test-folder-backends.py', 'test-linux-package.py')
_IO_BOOTSTRAP = r"""
import base64, hashlib, json, os, runpy, sys, tempfile
from pathlib import Path
if os.getuid() != 0 or os.geteuid() != 0:
    raise ValueError("The isolated backing setup requires the system administrator")
digests = json.loads(sys.argv.pop(1))
packet = json.loads(sys.stdin.buffer.read(2 * 1024**2))
names = ('test-folder-io-error.py', 'test-folder-backends.py', 'test-linux-package.py')
if sorted(packet) != sorted(names) or sorted(digests) != sorted(names):
    raise ValueError("Unexpected I/O campaign inputs")
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="lurker-io-tools-", dir="/var/tmp") as tmp:
    root = Path(tmp)
    if root.resolve(strict=True) != root or root.stat().st_uid != 0 or root.stat().st_mode & 0o077:
        raise ValueError("Unsafe campaign tools directory")
    for name in names:
        data = base64.b64decode(packet[name], validate=True)
        if not 0 < len(data) <= 256 * 1024 or hashlib.sha256(data).hexdigest() != digests[name]:
            raise ValueError("I/O campaign script digest mismatch")
        with (root / name).open("xb") as script:
            script.write(data)
            os.fchmod(script.fileno(), 0o444)
    # The isolated login worker needs read access to the scripts only.
    root.chmod(0o711)
    runpy.run_path(str(root / names[0]), run_name="__main__")
"""


def io_program(inputs, sudo):
    scripts = dict(script_bytes(inputs, 'linux-recovery', _IO_SCRIPTS))
    digests = {name: hashlib.sha256(data).hexdigest() for name, data in scripts.items()}
    packet = {name: base64.b64encode(data).decode('ascii') for name, data in scripts.items()}
    argv = [sudo, '-n', '--', administrator_python(), '-I', '-S', '-B', '-c', _IO_BOOTSTRAP,
            json_bytes(digests).decode('ascii').strip()]
    return argv, json_bytes(packet)


def run_campaign(case, context):
    case.guard()
    inputs, identity, state = context["inputs"], context["identity"], context["state"]
    campaign = case.recipe["operation"]
    parameters = case.recipe["parameters"]
    if (platform.system() != identity.system or identity.system != "Linux"
            or not 0 < identity.uid == os.getuid() == os.geteuid()
            or case.recipe != campaign_recipe(identity.host_id, campaign, **parameters)):
        raise ValueError("campaign requires the assigned Linux login and frozen recipe")
    cli = installed_candidate(case, state)
    cli_sha = state["installed"]["files"][cli.lstrip("/")]["sha256"]
    commit = inputs.product["commit"]
    commands = prerequisites(case, campaign, commit)
    env = private_environment(case, inputs)
    control = None
    _, before = capture_storage(case, inputs, identity, env, "campaign-before")
    if before.get("valid") is not True:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", True)
    root, report = None, {}
    if campaign == "full-storage":
        script = stage_campaign(inputs, case.work, campaign)
        python = [inputs.tools["python"], "-I", "-S", "-B", str(script)]
        root, stamp = mount_backing(case, identity, env, commands)
        argv = [*python, cli, str(root), "--commit", commit, "--type", parameters["backend"],
                "--fault", parameters["fault"], "--runtime-tests"]
    else:
        python, control = io_program(inputs, identity.sudo)
        argv = [*python, "--disposable", "--json-output",
                "--login", pwd.getpwuid(identity.uid).pw_name, "--binary", cli,
                "--commit", commit, "--backend", parameters["backend"]]
    case.cleanup = "unknown"
    try:
        result = case.operation("storage-fault", argv, case.work, env, timeout_seconds=2100, control_input=control)
        detail = dict(argv=argv, exit_value=result["exit"], duration_ms=result["duration_ms"], log=result["published_log"])
        if result["status"] == "timeout":
            case.check("fault-observed", False, failure_reason="timeout", **detail)
        report = load_json(bounded_regular_file(result["log"], 65536))
        case.add_evidence("storage-fault-result", report)
        observed, preserved = verify_fault(report, parameters, commit, cli_sha)
        case.check("fault-observed", observed, **detail)
        case.check("commits-preserved", preserved and result["exit"] == 0)
        installed = installed_package_unchanged(state)
        case.add_evidence("campaign-installed-final", installed)
        case.check("installed-source-unchanged", installed.get("bytes_match") is True and installed.get("admin_owned") is True)
    finally:
        if root is not None:
            closed = (isinstance(report, dict) and report.get("fixture") == str(root)
                      and report.get("status") == "passed" and report.get("close_exit") == 0
                      and release_backing(case, identity, env, commands, root, stamp))
        else:
            closed = isinstance(report, dict) and report.get("cleanup") == "clean"
        _, after = capture_storage(case, inputs, identity, env, "campaign-after", cleanup=True)
        case.cleanup = "clean" if closed and before == after and not case.retained else "retained"
        if case.cleanup == "retained":
            case.retained.append({"kind": campaign, "operation": str(root or case.work), "reason": "protocol"})
    case.check("native-inventory-restored", before == after)
    case.check("cleanup-complete", case.cleanup == "clean")
