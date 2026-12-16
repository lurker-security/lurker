"""Freeze native package choices before changing the installed package state."""

import os
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
from typing import Callable

from lurker_lab.common.records import atomic_json, sha256_file


def command(argv, *, check=True, timeout=120):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                            env=dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive",
                                     HOMEBREW_NO_AUTO_UPDATE="1", HOMEBREW_NO_INSTALL_CLEANUP="1",
                                     HOMEBREW_NO_ENV_HINTS="1"))
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {argv!r}\n{result.stderr[-4000:]}")
    return result


def apt_installed(name):
    result = command(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}", name], check=False)
    status, separator, version = result.stdout.partition("\t")
    return version.strip() if result.returncode == 0 and separator and status == "ii " else None


def apt_candidate(name):
    result = command(["/usr/bin/apt-cache", "policy", name])
    match = re.search(r"^\s*Candidate: (\S+)$", result.stdout, re.MULTILINE)
    if not match or match[1] == "(none)":
        raise RuntimeError(f"no native package candidate for {name}")
    return match[1]


def apt_repository_state():
    paths = [Path("/etc/apt/sources.list")]
    paths += sorted(Path("/etc/apt/sources.list.d").glob("*"))
    paths += sorted(Path("/etc/apt/mirrors").glob("*"))
    return {"policy": command(["/usr/bin/apt-cache", "policy"]).stdout,
            "sources": {str(path): sha256_file(path) for path in paths if path.is_file()}}


@dataclass(frozen=True)
class PackageAdapter:
    manager: str
    installed: Callable
    candidate: Callable
    repository_state: Callable
    refresh: list[str]
    install: list[str]
    argument: Callable


def package_adapter(manager, sudo, versions=None):
    if manager == "apt":
        return PackageAdapter(
            manager, apt_installed, apt_candidate, apt_repository_state,
            [sudo, "-n", "/usr/bin/apt-get", "update"],
            [sudo, "-n", "/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", "/usr/bin/apt-get",
             "install", "-y", "--no-remove", "--no-install-recommends"],
            lambda name, version: name + "=" + version,
        )
    if manager == "pkg":
        from . import pkg_packages
        return PackageAdapter(
            manager, pkg_packages.installed, pkg_packages.candidate, pkg_packages.repository_state,
            [sudo, "-n", pkg_packages.PKG, "update"],
            [sudo, "-n", pkg_packages.PKG, "install", "-y", "-U"],
            lambda name, version: name + "-" + version,
        )
    if manager == "brew":
        from . import brew_packages
        return PackageAdapter(
            manager, brew_packages.installed, brew_packages.candidate, brew_packages.repository_state,
            [], [brew_packages.BREW, "install", "--formula"],
            lambda name, version: name,
        )
    if manager == "pacman":
        from . import pacman_packages
        return PackageAdapter(
            manager, pacman_packages.installed, pacman_packages.candidate, pacman_packages.repository_state,
            [],
            [sudo, "-n", pacman_packages.PACMAN, "-S", "--needed", "--noconfirm"],
            lambda name, version: name + "=" + version,
        )
    if manager == "dnf":
        from . import rpm_packages
        return PackageAdapter(
            manager, rpm_packages.installed, lambda name: rpm_packages.dnf_candidate(name, sudo),
            lambda: rpm_packages.repository_state(manager),
            [sudo, "-n", rpm_packages.DNF, "makecache", "--refresh"],
            [sudo, "-n", rpm_packages.DNF, "--setopt=metadata_expire=never", "install", "-y"],
            lambda name, version: name + "-" + version,
        )
    if manager == "zypper":
        from . import rpm_packages
        return PackageAdapter(
            manager, rpm_packages.installed, rpm_packages.zypper_candidate,
            lambda: rpm_packages.repository_state(manager),
            [sudo, "-n", rpm_packages.ZYPPER, "--non-interactive", "refresh"],
            [sudo, "-n", rpm_packages.ZYPPER, "--non-interactive", "--no-refresh", "install", "--no-recommends"],
            lambda name, version: name + "=" + version,
        )
    if manager in ("pkgin", "pkg_add"):
        from . import bsd_packages
        if manager == "pkgin":
            refresh = [sudo, "-n", bsd_packages.PKGIN, "-y", "update"]
            install = [sudo, "-n", bsd_packages.PKGIN, "-y", "install"]
        else:
            refresh = []
            install = [sudo, "-n", "/usr/sbin/pkg_add", "-I"]
        return PackageAdapter(
            manager, lambda name: bsd_packages.installed(manager, name, (versions or {}).get(name)),
            lambda name: bsd_packages.candidate(manager, name, sudo),
            lambda: bsd_packages.repository_state(manager, sudo), refresh, install,
            lambda name, version: name + "-" + version,
        )
    if manager == "emerge":
        from . import portage_packages
        return PackageAdapter(
            manager, portage_packages.installed, portage_packages.candidate, portage_packages.repository_state,
            [sudo, "-n", portage_packages.EMERGE, "--sync"],
            [sudo, "-n", portage_packages.EMERGE, "--ask=n", "--autounmask=n", "--usepkg", "--getbinpkg", "--noreplace", "--oneshot"],
            lambda name, version: "=" + version,
        )
    raise ValueError(f"native package adapter is unavailable: {manager}")


def installed_versions(adapter, names):
    if adapter.manager == "brew":
        from .brew_packages import inventory
        return inventory(names)
    return {name: adapter.installed(name) for name in names}


def satisfies(profile, name, version):
    if not version:
        return False
    minimum = profile.get("package_minimums", {}).get(name)
    if minimum:
        # Only profiles with numeric upstream release components use this rule.
        match = re.fullmatch(r"([0-9]+(?:[.][0-9]+)*)(?:nb[0-9]+|(?:p[0-9]+)?(?:v[0-9]+)?)", version)
        return bool(match) and tuple(map(int, match[1].split("."))) >= tuple(map(int, minimum.split(".")))
    return profile.get("package_pins", {}).get(name, version) == version


def prepare_packages(profile, sudo, journal, *, apply):
    """Save the selected versions and original state before the first install."""
    if profile["manager"] == "pacman":
        from .arch_packages import prepare
        return prepare(profile, sudo, journal, apply=apply)
    pins = profile.get("package_pins", {})
    adapter = package_adapter(profile["manager"], sudo, pins)
    journal = Path(journal)
    before = installed_versions(adapter, profile["packages"])
    from .providers import alternatives
    providers = alternatives(profile, before)
    before = {name: version for name, version in before.items() if name not in providers}
    missing = [name for name, version in before.items() if not satisfies(profile, name, version)]
    if missing and apply and adapter.refresh:
        update = command(adapter.refresh, timeout=600)
        (journal / (adapter.manager + "-update.log")).write_text(update.stdout + update.stderr)
    selected = {name: (pins.get(name) or adapter.candidate(name)) if name in missing else version
                for name, version in before.items()}
    for name in missing:
        if not satisfies(profile, name, selected[name]):
            raise ValueError(f"{name} candidate {selected[name]} does not meet the profile requirement")
    lock = {"schema": 1, "profile_sha256": profile["sha256"], "manager": adapter.manager,
            "packages": selected, "providers": providers, "observed_before": before, "repository": adapter.repository_state()}
    atomic_json(journal / "dependency-lock.json", lock)
    changes = []
    if missing and apply:
        owner = os.getuid() if adapter.manager == "brew" else "root"
        proposed = {"id": "native-packages", "owner": owner, "before": before,
                    "requested": {name: selected[name] for name in missing}, "status": "started"}
        atomic_json(journal / "packages-step.json", proposed)
        result = command([*adapter.install, *[adapter.argument(name, selected[name]) for name in missing]], timeout=3600)
        (journal / (adapter.manager + "-install.log")).write_text(result.stdout + result.stderr)
        after = installed_versions(adapter, before)
        observed = {name: after[name] for name in missing}
        if observed != proposed["requested"]:
            raise RuntimeError("installed native package versions differ from the frozen lock")
        # Dependencies may have changed as part of the native transaction.
        # Restart against the actual completed set, without requesting those changes.
        for name in before.keys() - observed.keys():
            actual = after[name]
            if not satisfies(profile, name, actual):
                raise RuntimeError(f"native transaction lost a prerequisite: {name}")
            selected[name] = actual
        atomic_json(journal / "dependency-lock.json", lock)
        proposed.update(observed=observed, status="ready")
        atomic_json(journal / "packages-step.json", proposed)
        changes.append(proposed)
    return lock, changes, missing
