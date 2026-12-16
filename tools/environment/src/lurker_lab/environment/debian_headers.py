"""Request headers for the running Debian image without changing kernels."""

from pathlib import Path
import re

from lurker_lab.common.linux_kernel import headers
from lurker_lab.common.records import atomic_json
from .packages import command, package_adapter


def prepare(identity, journal, *, apply):
    if not apply:
        return []
    release = identity.release
    if not re.fullmatch(r"[0-9][a-z0-9.+-]*", release):
        return []  # A custom kernel may need administrator-supplied headers.
    before = headers(release)
    if before["status"] == "ready":
        return []

    # An unversioned linux-headers-amd64 can pull a different kernel.
    apt = package_adapter("apt", identity.sudo)
    image = "linux-image-" + release
    name = "linux-headers-" + release
    version = apt.installed(image) or apt.installed(image + "-unsigned")
    if not version or apt.installed(name):
        return []
    policy = command(["/usr/bin/apt-cache", "policy", name])
    if not re.search(r"^\s*Candidate: " + re.escape(version) + r"$", policy.stdout, re.MULTILINE):
        return []

    package = apt.argument(name, version)
    change = {"id": "debian-kernel-headers", "owner": "root", "before": before["observed"],
              "requested": {"package": package, "release": release}, "status": "started"}
    receipt = Path(journal) / "debian-headers.json"
    atomic_json(receipt, change)
    command([*apt.install, "--no-upgrade", package], timeout=600)
    after = headers(release)
    if apt.installed(name) != version or after["status"] != "ready":
        raise RuntimeError("Debian headers do not match the running kernel after installation")
    change.update(observed=after["observed"], status="ready")
    atomic_json(receipt, change)
    return [change]
