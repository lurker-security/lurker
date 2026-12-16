"""Restart the native worker after package changes without repeating installation."""

import hashlib
import os
from pathlib import Path
import sys

from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file


def restart(request):
    if sha256_file(request["tools_path"]) != request["tools_sha256"]:
        raise ValueError("worker source changed before its package-stage restart")
    python = request["python"]
    if not Path(python).is_absolute():
        raise ValueError("worker restart requires its selected absolute interpreter")
    os.execv(python, [python, *sys.orig_argv[1:]])
    raise RuntimeError("package-stage interpreter restart did not occur")


def observe(lock, sudo):
    from .packages import installed_versions, package_adapter
    if lock["manager"] == "pacman":
        from .arch_packages import inventory
        if inventory() != lock["cohort"]["accepted"]:
            raise ValueError("native Arch cohort changed after the completed package transaction")
    adapter = package_adapter(lock["manager"], sudo, lock["packages"])
    actual = installed_versions(adapter, lock["packages"])
    if actual != lock["packages"]:
        raise ValueError("managed package versions changed after the completed package transaction")


def prepare(request, profile, sudo, journal, *, package_prepare, restart_worker=restart):
    root = Path(journal)
    checkpoint = root / "packages-completed.json"
    request_digest = hashlib.sha256(json_bytes(request)).hexdigest()
    if checkpoint.exists():
        if checkpoint.is_symlink() or not checkpoint.is_file():
            raise ValueError("unsafe package-stage checkpoint")
        saved = read_json(checkpoint)
        if (saved["schema"] != 1 or saved["request_sha256"] != request_digest
                or saved["profile_sha256"] != profile["sha256"] or saved["lock"]["manager"] != profile["manager"]
                or sha256_file(root / "dependency-lock.json") != saved["dependency_lock_sha256"]):
            raise ValueError("package-stage checkpoint differs from the frozen worker inputs")
        observe(saved["lock"], sudo)
        atomic_json(root / "package-stage-resume.json", {"schema": 1, "checkpoint_sha256": sha256_file(checkpoint),
                    "pid": os.getpid(), "python": sys.executable, "version": list(sys.version_info[:3])})
        return saved["lock"], saved["changes"], saved["missing"]
    lock, changes, missing = package_prepare(profile, sudo, root, apply=request["action"] == "apply")
    if changes:
        if request["action"] != "apply":
            raise ValueError("verification unexpectedly changed native packages")
        atomic_json(checkpoint, {"schema": 1, "request_sha256": request_digest, "profile_sha256": profile["sha256"],
                    "dependency_lock_sha256": sha256_file(root / "dependency-lock.json"), "lock": lock,
                    "changes": changes, "missing": missing, "pid": os.getpid(), "python": sys.executable,
                    "version": list(sys.version_info[:3])})
        restart_worker(request)
        raise RuntimeError("package-stage interpreter restart did not occur")
    return lock, changes, missing
