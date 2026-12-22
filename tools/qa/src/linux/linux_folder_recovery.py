"""Run the installed R03 folder worker recovery cases on Linux."""

import hashlib
import os
from pathlib import Path
import platform
import re
import signal

from lurker_lab.suites.campaigns.campaign_assets import stage_scripts
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.directories.directory_preferences import case_sessions
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES, linux_worker_loss_key
from lurker_lab.suites.storage.storage_inventory import capture_storage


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
                and report["runtime_removed"] is True)
    except (KeyError, TypeError, ValueError):
        return False


def early_failure_request(job, report, backend, uid, commit, cli_sha):
    """Match a refused create or first mount before the workload starts."""
    phase = report["failed_stage"]
    root = Path(report["retained"])
    no_session = "lurker: Target must identify exactly one directory session owned by you."
    if (backend not in DIRECTORY_ENGINES or root.parent != job
            or not re.fullmatch("lurker-folder-crash-" + backend + "-[a-z0-9_]{8}", root.name)
            or report["os"] != "Linux" or report["backend"] != backend or report["status"] != "failed"
            or report["source_commit"] != commit or report["cli_sha256"] != cli_sha
            or phase not in ("create", "mount") or not report["error"].startswith(f"{phase} exit=1:")
            or report["ordinary_cleanup_exit"] != 1 or "killed" in report or "fsync_complete" in report
            or report["ordinary_cleanup_error"].strip() != no_session):
        raise ValueError("The initial directory command or normal cleanup differs.")
    return dict(action="check-folder", root=str(root), uid=uid, phase=phase)


def unused_folder(request):
    root, uid = Path(request["root"]), request["uid"]
    source, point = root / "encrypted vault", root / "mounted vault"
    if str(root) in Path("/proc/self/mountinfo").read_text():
        raise ValueError("The original folder still has a mount.")
    if not uid or os.getuid() != uid or os.geteuid() != uid or root.resolve(strict=True) != root:
        raise ValueError("The private folder or login owner changed.")
    folders = [root, source]
    if request["phase"] == "mount" and os.path.lexists(point):
        folders.append(point)
    for folder in folders:
        info = folder.lstat()
        if info.st_mode != 0o40700 or info.st_uid != uid:
            raise ValueError("The private folder owner or mode changed.")
    if (set(root.iterdir()) != set(folders[1:]) or point in folders and any(point.iterdir())
            or case_sessions(source, point)):
        raise ValueError("The original folder still has a session or other output.")
    return {"clean": True, "preserved": str(source)}


def early_failure_inputs(owner, case, job, evidence, package):
    backend = case["key"].split("/")[2]
    command = evidence("R03", "folder-worker-loss-command")
    before = evidence("R03", "folder-recovery-before")
    python = evidence("B05", "package-prepare-command")["argv"][2]
    retained = dict(kind=OPERATION, reason="protocol", operation=str(job))
    cli = "/usr/lib/lurker/bin/lurker"
    step = case["steps"][-1]
    if (case["key"] != linux_worker_loss_key(owner["host_id"], backend) or case["cleanup"] != "retained"
            or step["id"] != "worker-loss-recovery" or any(s["status"] != "PASS" for s in case["steps"][:-1])
            or command["status"] != "completed" or command["exit"] != 1 or command["retained"]
            or command["argv"] != step["argv"] or step["argv"][-4:] != ["--work-root", str(job), cli, backend]
            or not before["valid"] or before != evidence("R03", "folder-recovery-after")
            or evidence("R03", "retained-resources")["resources"] != [retained]
            or evidence("B06", "package-probe-observation")["candidate_processes"] != []
            or not re.fullmatch(r"/usr/bin/python3(?:\.[0-9]+)?", python)):
        raise ValueError("The failed directory command or storage inventory differs.")
    request = early_failure_request(job, evidence("R03", "folder-worker-loss-result"), backend, owner["uid"],
                                    package["product_commit"], package["files"][cli[1:]]["sha256"])
    return python, request, before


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
    script = stage_scripts(inputs, case.work, "linux-recovery", SCRIPTS)
    argv = [python, "-I", "-S", "-B", str(script), "--runtime-tests", "--source-commit", inputs.product["commit"],
            "--work-root", str(case.work), cli, backend]
    report, result = {}, {}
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
        if stable and not closed and result.get("exit") == 1 and result["status"] == "completed":
            try:
                request = early_failure_request(case.work, report, backend, identity.uid, inputs.product["commit"], cli_sha)
                proof = unused_folder(request)
            except (OSError, AttributeError, KeyError, TypeError, ValueError):
                pass
            else:
                case.add_evidence("unused-folder", proof)
                closed = True
        case.cleanup = "clean" if stable and closed else "retained"
        if case.cleanup == "retained":
            case.retained.append({"kind": "linux-folder-recovery", "operation": str(case.work), "reason": "protocol"})
    case.check("native-inventory-restored", stable)
    case.check("cleanup-complete", case.cleanup == "clean")
