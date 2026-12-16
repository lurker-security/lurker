"""Install development files for the exact running Fedora kernel."""

from pathlib import Path
import re

from lurker_lab.common.records import atomic_json
from lurker_lab.common.linux_kernel import headers
from .packages import command
from .protected_install import trusted_path
from .rpm_packages import DNF


def prepare(identity, journal, *, apply):
    release = identity.release
    before = headers(release)
    if not apply or before["status"] == "ready":
        return []
    if not re.fullmatch(r"[0-9][A-Za-z0-9._+~-]*\." + re.escape(identity.arch), release):
        raise ValueError("invalid running Fedora kernel identity")

    trusted_path(DNF)
    dnf = [identity.sudo, "-n", DNF, "--setopt=metadata_expire=never"]
    selection = "kernel-devel-" + release
    result = command([*dnf, "repoquery", "--available",
                      "--queryformat", "%{name}\t%{epoch}\t%{version}-%{release}.%{arch}\n",
                      selection], check=False)
    journal = Path(journal)
    (journal / "fedora-headers-query.log").write_text(result.stdout + result.stderr)
    editions = set(result.stdout.splitlines())
    if result.returncode or not editions:
        return []
    rows = [row.split("\t") for row in editions]
    if len(rows) != 1 or len(rows[0]) != 3:
        raise ValueError("ambiguous Fedora kernel-devel release")
    name, epoch, edition = rows[0]
    if name != "kernel-devel" or not epoch.isascii() or not epoch.isdecimal() or edition != release:
        raise ValueError("Fedora kernel-devel does not match the running release")

    candidate = f"{name}-{epoch}:{edition}"
    change = {"id": "fedora-kernel-headers", "owner": "root", "before": before["observed"],
              "requested": {"package": candidate, "release": release}, "status": "started"}
    receipt = journal / "fedora-headers.json"
    atomic_json(receipt, change)
    install = command([*dnf, "--setopt=install_weak_deps=False", "--setopt=installonly_limit=0",
                       "install", "-y", candidate], timeout=600)
    (journal / "fedora-headers-install.log").write_text(install.stdout + install.stderr)
    after = headers(release)
    if after["status"] != "ready":
        raise RuntimeError("Fedora kernel-devel did not provide headers for the running kernel")
    change.update(observed=after["observed"], status="ready")
    atomic_json(receipt, change)
    return [change]
