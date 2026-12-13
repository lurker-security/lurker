"""Run the installed R03 folder worker recovery cases on Linux."""

import hashlib
import os
from pathlib import Path
import platform
import re
import signal
from zipfile import ZipFile

from lurker_lab.common.records import atomic_bytes, sha256_file
from .bsd_reader_admin import bounded_regular_file
from .bundles import load_json
from .catalog import assertion, key_for
from .installed import installed_candidate, private_environment
from .installed_helper import installed_package_unchanged
from .qualification_scope import linux_worker_loss_key
from .storage_inventory import capture_storage


OPERATION = "linux-folder-recovery"
SCRIPTS = ("test-folder-crash.py", "test-folder-backends.py")
RUNTIME = ("import os,signal,sqlite3\nfd=os.pidfd_open(os.getpid())\n"
           "try: signal.pidfd_send_signal(fd,0)\nfinally: os.close(fd)\n")
PAYLOAD_DIGEST = hashlib.sha256(bytes(range(256)) * 32).hexdigest()


def linux_folder_recovery_recipe(host, backend):
    return {"schema": 1, "key": linux_worker_loss_key(host, backend),
            "id": "R03", "host": host, "suite": "regression", "operation": OPERATION, "artifact_kind": "installed",
            "timeout_seconds": 1800, "requires": [key_for(host, "B05")], "fixture": "encrypted-directory",
            "privilege": "login-user", "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": {"backend": backend}, "assertions": [assertion(name) for name in (
                "installed-artifact-match", "linux-recovery-runtime-ready", "storage-inventory-readable",
                "worker-loss-recovery", "installed-source-unchanged", "native-inventory-restored", "cleanup-complete")]}


def stage_scripts(inputs, directory, scripts=SCRIPTS):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("Linux recovery requires the frozen suite archive")
    with ZipFile(inputs.tools_archive) as archive:
        for name in scripts:
            entry = archive.getinfo("lurker_lab/_assets/linux-recovery/" + name)
            if not 0 < entry.file_size <= 256 * 1024:
                raise ValueError("Linux recovery script exceeds the asset size bound")
            atomic_bytes(directory / name, archive.read(entry))
    return directory / scripts[0]


def recovery_matches(report, backend, uid, release, commit, cli_sha256):
    try:
        worker = report["killed"]
        terminal = report["backend_terminal_result"]
        exited = (terminal == "signaled" and report.get("backend_exit_signal") == signal.SIGKILL
                  or terminal == "unavailable" and "backend_exit_signal" not in report)
        return (report["status"] == "passed" and report["backend"] == backend
                and report["os"] == "Linux" and report["kernel"] == release
                and report["source_commit"] == commit and report["cli_sha256"] == cli_sha256
                and report["committed_sha256"] == PAYLOAD_DIGEST and report["fsync_complete"] is True
                and report["wal"] == "FULL/uncheckpointed-before-kill" and report["repair"] is False
                and type(worker["pid"]) is int and worker["pid"] > 1 and worker["uid"] == uid
                and re.fullmatch(r"[1-9][0-9]*", worker["birth"]) is not None
                and worker["signal"] == "SIGKILL" and worker["pidfd"] is True
                and type(report["normal_close_exit"]) is int and report["normal_close_exit"] > 0
                and report["unclean_close_reported"] is True and exited and "retained" not in report
                and re.fullmatch(rf"/tmp/lurker-folders-{uid}/failed-session-[a-zA-Z0-9_-]+",
                                 report["backend_exit_evidence"]) is not None)
    except (KeyError, TypeError, ValueError):
        return False


def linux_folder_recovery_case(case, inputs, identity, state):
    case.guard()
    backend = case.recipe["parameters"]["backend"]
    expected = linux_folder_recovery_recipe(identity.host_id, backend)
    if (identity.system != platform.system() or identity.system != "Linux"
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned["key"] != expected["key"]):
        raise ValueError("Linux recovery requires its frozen Linux login-user case")
    cli = installed_candidate(case, state)
    cli_sha = state["installed"]["files"][cli.lstrip("/")]["sha256"]
    environment = private_environment(case, inputs)
    python = inputs.tools["python"]
    runtime = case.operation("folder-recovery-runtime", [python, "-I", "-S", "-B", "-c", RUNTIME],
                             case.work, environment, timeout_seconds=30)
    if runtime["status"] == "completed" and runtime["exit"] != 0 and not case.retained:
        case.block("setup", {"capability": "linux.sqlite3-pidfd"})
    case.check("linux-recovery-runtime-ready", runtime["status"] == "completed" and runtime["exit"] == 0 and not case.retained)
    _, before = capture_storage(case, inputs, identity, environment, "folder-recovery-before")
    if before.get("valid") is not True and not case.retained:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", before.get("valid") is True and not case.retained)
    script = stage_scripts(inputs, case.work)
    argv = [python, "-I", "-S", "-B", str(script), "--runtime-tests", "--source-commit", inputs.product["commit"],
            "--work-root", str(case.work), cli, backend]
    report, stable = {}, False
    case.cleanup = "unknown"
    try:
        result = case.operation("folder-worker-loss", argv, case.work, environment, timeout_seconds=1500)
        if result["status"] == "completed" and not case.retained:
            try:
                report = load_json(bounded_regular_file(result["log"], 65536))
            except (OSError, ValueError):
                pass
        case.add_evidence("folder-worker-loss-result", report)
        matched = (result["exit"] == 0 and not case.retained
                   and recovery_matches(report, backend, identity.uid, identity.release, inputs.product["commit"], cli_sha))
        case.check("worker-loss-recovery", matched, argv=argv, exit_value=result["exit"],
                   duration_ms=result["duration_ms"], log=result["published_log"])
        installed = installed_package_unchanged(state)
        case.add_evidence("folder-recovery-installed-final", installed)
        case.check("installed-source-unchanged", installed.get("bytes_match") is True and installed.get("admin_owned") is True)
    finally:
        _, after = capture_storage(case, inputs, identity, environment, "folder-recovery-after", cleanup=True)
        stable = after == before and not case.retained
        closed = isinstance(report, dict) and (report.get("status") == "passed" or report.get("ordinary_cleanup_exit") == 0)
        case.cleanup = "clean" if stable and closed else "retained"
        if case.cleanup == "retained":
            case.retained.append({"kind": "linux-folder-recovery", "operation": str(case.work), "reason": "protocol"})
    case.check("native-inventory-restored", stable)
    case.check("cleanup-complete", case.cleanup == "clean")
