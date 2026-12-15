"""Exercise CryFS on the admitted CGD/NTFS fixture and close it first."""

import os
from pathlib import Path
import secrets

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import MountGuard
from .netbsd_cryfs_mapping import cryfs_mount_matches
from .netbsd_mapping_case import cryfs_process_snapshot
from lurker_lab.suites.storage.storage_inventory import capture_storage


def cryfs_namespace(case, inputs, cli, fixture, payloads):
    target = case.work / "cryfs-mnt"
    target.mkdir(mode=0o700)
    original_target = mount_root_metadata(target.lstat())
    vault = Path(fixture.claim["mountpoint"]) / "cryfs-vault"
    environment, identity = cli.environment, cli.identity
    args = [cli.binary, "--color=never"]
    secret = secrets.token_urlsafe(32).encode("ascii")
    _, before = capture_storage(case, inputs, identity, environment, "cryfs-layer-before")
    processes = cryfs_process_snapshot(case.operation, case, inputs, environment, "cryfs-layer-processes-before")
    case.check("cryfs-backing-state-known", before.get("valid") is True and not case.retained)
    mounted, clean = None, False

    def command(label, argv, prompts):
        result = case.private_terminal_operation(label, args + argv, case.work, environment, inputs,
                                                 prompts, [secret] * len(prompts), timeout_seconds=300)
        complete = result["status"] == "completed" and result["exit"] == 0 and result["protocol_valid"] is True
        return result, complete and not case.retained

    try:
        with fixture.mount_guard() as backing:
            backing.check(writable=True)
            created, good = command("cryfs-created-on-ntfs", ["create", "--type", "cryfs", str(vault)],
                                    ["Passphrase: ", "Confirm passphrase: "])
            if good:
                descriptor = open_mount_directory(str(vault))
                try:
                    backing.check_descriptor(descriptor, writable=True)
                finally:
                    os.close(descriptor)
            case.check("cryfs-created-on-ntfs", good, log=created["published_log"], exit_value=created["exit"])
            opened, good = command("cryfs-mounted", ["mount", "--type", "cryfs", str(vault), str(target)], ["Passphrase: "])
            if good:
                descriptor = open_mount_directory(str(target))
                try:
                    observed = fixture.probe.identity(str(target), descriptor)
                finally:
                    os.close(descriptor)
                if cryfs_mount_matches(observed, vault) and observed["root"]["uid"] == identity.uid:
                    mounted = observed
            case.check("cryfs-mounted", mounted is not None, log=opened["published_log"], exit_value=opened["exit"])
            program = ("import sys;sys.path.insert(0,sys.argv.pop(1));"
                       "from lurker_lab.suites.netbsd.netbsd_cryfs_namespace_worker import main;raise SystemExit(main())")
            request = {"vault": str(vault), "mount": mounted, "compiled": fixture.compiled_probe,
                       "inputs": str(payloads), "journal": str(case.work / "cryfs-namespace-journal")}
            worker = case.operation("cryfs-namespace", [inputs.tools["python"], "-I", "-B", "-c", program, str(inputs.tools_archive)],
                                    case.work, environment, control_input=json_bytes(request), timeout_seconds=900)
            with Path(worker["log"]).open("rb") as stream:
                packet = stream.read(256 * 1024 + 1)
            completed = worker["status"] == "completed" and worker["exit"] == 0 and not case.retained
            report = load_json(packet) if completed and len(packet) <= 256 * 1024 else {}
            case.check("cryfs-namespace", report.get("status") == "PASS", log=worker["published_log"], exit_value=worker["exit"],
                       failure_reason="timeout" if worker["status"] == "timeout" else "assertion")
            backing.check(writable=True)
    finally:
        secret = None
        try:
            if not case.retained:
                closed = mounted is None
                if mounted is not None:
                    installed = installed_package_unchanged(cli.state)
                    if installed.get("bytes_match") is True and installed.get("admin_owned") is True:
                        with MountGuard(str(target), mounted, identity.uid, probe=fixture.probe):
                            pass
                        result = case.cleanup_operation("cryfs-close", args + ["unmount", "--type", "auto", str(target)],
                                                        case.work, environment, timeout_seconds=300)
                        closed = result["status"] == "completed" and result["exit"] == 0 and not case.retained
                if closed and mount_root_metadata(target.lstat()) == original_target:
                    _, after = capture_storage(case, inputs, identity, environment, "cryfs-layer-after", cleanup=True)
                    live = cryfs_process_snapshot(case.cleanup_operation, case, inputs, environment, "cryfs-layer-processes-after")
                    if before == after and processes == live and not case.retained:
                        target.rmdir()
                        clean = True
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence("cryfs-layer-cleanup-error", {"error_type": type(error).__name__})
        if not clean:
            fixture.uncertain = True
    case.check("cryfs-closed-before-backing", clean and mounted is not None)
