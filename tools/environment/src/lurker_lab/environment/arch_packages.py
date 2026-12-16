"""Install Arch prerequisites from the current host catalog."""

import os
from pathlib import Path

from lurker_lab.common.records import atomic_json, sha256_file
from . import pacman_packages as native
from .pacman_cohort import package_list, verify


def step(name, argv, journal):
    from .packages import command
    path = Path(journal)
    record = {"id": name, "owner": "root", "supervisor_uid": os.getuid(), "argv": argv, "status": "started"}
    atomic_json(path / (name + ".json"), record)
    result = command(argv, check=False, timeout=3600)
    log = path / (name + ".log")
    log.write_text(result.stdout + result.stderr)
    record.update(exit=result.returncode, log_sha256=sha256_file(log), status="failed" if result.returncode else "ready")
    atomic_json(path / (name + ".json"), record)
    if result.returncode:
        raise RuntimeError(name + " failed; see its retained native operation log")
    return record


def inventory():
    packages = package_list(native.query([native.PACMAN, "-Q"]).stdout)
    if not packages:
        raise ValueError("native pacman package inventory is empty")
    return packages


def prepare(profile, sudo, journal, *, apply):
    if profile.get("package_pins"):
        raise ValueError("Arch package version pins require one qualified repository snapshot")
    journal = Path(journal)
    before = inventory()
    managed = {name: before.get(name) for name in profile["packages"]}
    from .providers import alternatives
    providers = alternatives(profile, managed)
    managed = {name: version for name, version in managed.items() if name not in providers}
    missing = [name for name, version in managed.items() if version is None]
    repository = None
    planned = {}
    if missing and apply:
        atomic_json(journal / "pacman-cohort-before.json", before)
        planned = package_list(native.query([native.PACMAN, "-Sp", "--needed", "--noconfirm", "--print-format",
                                            "%n %v", *missing]).stdout)
        if planned.keys() & before.keys():
            raise ValueError("Arch prerequisites require changes to installed packages. Update the host separately.")
        selected = {name: planned.get(name, before.get(name)) for name in managed}
        if any(version is None for version in selected.values()):
            raise ValueError("native pacman install plan omits a required package")
    else:
        selected = {name: version or native.candidate(name) for name, version in managed.items()}
    repository = native.repository_state()
    cohort = {"before": before, "planned": planned, "expected": before | planned}
    lock = {"schema": 1, "profile_sha256": profile["sha256"], "manager": "pacman", "packages": selected,
            "providers": providers, "observed_before": managed, "repository": repository, "cohort": cohort}
    atomic_json(journal / "dependency-lock.json", lock)
    changes = []
    if missing and apply:
        record = {"id": "native-packages", "owner": "root", "before": managed, "requested": planned,
                  "cohort_before": before, "status": "started"}
        atomic_json(journal / "packages-step.json", record)
        if inventory() != before or native.repository_state() != repository:
            raise ValueError("native Arch package state changed after its plan was frozen")
        step("pacman-install", [sudo, "-n", native.PACMAN, "-S", "--needed", "--noconfirm", *missing], journal)
        after = inventory()
        try:
            verified = verify(before, planned, after)
            if {name: after.get(name) for name in selected} != selected:
                raise ValueError("native Arch prerequisite versions differ from their frozen choices")
        except ValueError as error:
            record.update(status="failed", cohort_observed=after, error=str(error))
            atomic_json(journal / "packages-step.json", record)
            raise
        cohort.update(accepted=verified["accepted"])
        record.update(status="ready", observed={name: after[name] for name in selected}, cohort_observed=after)
        atomic_json(journal / "packages-step.json", record)
        changes.append(record)
    else:
        cohort.update(accepted=before)
    atomic_json(journal / "dependency-lock.json", lock)
    return lock, changes, missing
