"""Read installed versions and compare release minimums. Ansible makes changes."""

import os
import re
import subprocess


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


def inventory(profile):
    manager = profile["manager"]
    names = profile["packages"] + profile.get("optional_packages", [])
    if manager == "brew":
        from .brew_packages import inventory as brew
        return brew(names)
    if manager == "pacman":
        from .arch_packages import inventory as arch
        versions = arch()
        return {name: versions.get(name) for name in names}
    if manager in ("pkgin", "pkg_add"):
        from .bsd_packages import inventory as bsd
        return bsd(manager, names)
    if manager == "apt":
        installed = apt_installed
    elif manager == "pkg":
        from .pkg_packages import installed
    elif manager in ("dnf", "zypper"):
        from .rpm_packages import installed
    elif manager == "emerge":
        from .portage_packages import installed
    else:
        raise ValueError(f"unknown native package manager {manager}")
    return {name: installed(name) for name in names}


def observe(profile):
    installed = inventory(profile)
    optional = {name: installed.pop(name, None) for name in profile.get("optional_packages", [])}
    missing = [name for name, version in installed.items() if not satisfies(profile, name, version)]
    record = {"schema": 1, "profile_sha256": profile["sha256"], "manager": profile["manager"],
              "packages": installed, "optional_packages": optional}
    return record, missing


def satisfies(profile, name, version):
    if not version:
        return False
    minimum = profile.get("package_minimums", {}).get(name)
    if not minimum:
        return True
    manager = profile["manager"]
    if manager in ("pkgin", "pkg_add"):
        from .bsd_packages import NETBSD_INFO, OPENBSD_INFO
        tool, operator = (NETBSD_INFO, ">=") if manager == "pkgin" else (OPENBSD_INFO, "->=")
        return command([tool, "-q", "-e", name + operator + minimum], check=False).returncode == 0
    if manager == "apt":
        return command(["/usr/bin/dpkg", "--compare-versions", version, "ge", minimum], check=False).returncode == 0
    if manager == "pacman":
        return int(command(["/usr/bin/vercmp", version, minimum]).stdout) >= 0
    if manager == "pkg":
        from .pkg_packages import PKG
        return command([PKG, "version", "-t", version, minimum]).stdout.strip() in ("=", ">")
    if manager in ("dnf", "zypper"):
        from .rpm_packages import RPM
        return command([RPM, "-q", "--whatprovides", f"{name} >= {minimum}"], check=False).returncode == 0
    if manager == "emerge":
        from .portage_packages import PORTAGEQ
        atom, _, slot = name.partition(":")
        query = f">={atom}-{minimum}" + (":" + slot if slot else "")
        return command([PORTAGEQ, "has_version", "/", query], check=False).returncode == 0
    if manager == "brew":
        # Formula revision suffixes do not affect a numeric upstream floor.
        upstream = version.partition("_")[0]
        return bool(re.fullmatch(r"[0-9]+(?:[.][0-9]+)*", upstream)) and (
            tuple(map(int, upstream.split("."))) >= tuple(map(int, minimum.split("."))))
    raise ValueError("unsupported package manager: " + manager)
