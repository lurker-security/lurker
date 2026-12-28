"""Measure only the native capabilities selected by this host's test recipes."""

import os
from pathlib import Path
import re
import stat
import subprocess

from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.common.checks import age_probe, cms_probe, gnupg_probe
from lurker_lab.common import linux_kernel
from lurker_lab.common.checks.probes import capability
from lurker_lab.common.recipes.component_proof import trusted_path
from lurker_lab.common.recipes.component_proof import observe_installation
from lurker_lab.common.recipes.filesystem_delivery import LINUX_BINARY


INSTALLED_CAPABILITIES = {"host.netbsd-fuse", "host.linux-filesystem"}
LINUX_FILESYSTEM_HELPERS = (
    "/usr/lib/lurker/" + LINUX_BINARY,
    "/usr/local/libexec/lurker-fs", "/usr/local/bin/lurker-fs",
    "/usr/libexec/lurker-fs", "/usr/bin/lurker-fs",
)


def linux_filesystem_helper():
    """Follow lurker-core's installed helper search before checking the selected protocol."""
    for candidate in LINUX_FILESYSTEM_HELPERS:
        try:
            path = Path(candidate).resolve(strict=True)
            mode = path.stat().st_mode
            if not stat.S_ISREG(mode) or not mode & 0o111:
                continue
            trusted_path(path)
        except (OSError, RuntimeError, ValueError):
            continue
        return str(path)
    raise ValueError("No trusted executable lurker-fs in the installed helper search paths")


def filesystem_helper(system, environment):
    if system == "Linux":
        from lurker_lab.common.checks.filesystem_probes import linux_marker as marker
        path = linux_filesystem_helper()
        name = "host.linux-filesystem"
    else:
        from lurker_lab.common.checks.filesystem_probes import guardian_marker as marker
        path = "/usr/local/sbin/lklfuse-host-guardian"
        name = "host.freebsd-guardian"
        trusted_path(path)
    result = marker(path, environment)
    ready = result == {"exit": 0, "marker": "lurker-userspace-5"} if system == "Linux" else result is True
    return capability(name, {"protocol": 5}, {"path": path, "sha256": sha256_file(path), "marker": result}, ready)


def corrected_driver(environment):
    from lurker_lab.common.checks.filesystem_probes import UFS2_SOURCE as SOURCE
    # Upstream fuse-ufs also accepts --help. Verify the protected artifact and
    # both corrections before any case can mount through this binary.
    installed = observe_installation("linux-ufs2", "fuse-ufs")
    expected = {"retained-prerequisites.patch": "77aa05e6e9f1cec64eb9e7338fbc4c5969a74a0bf296fd2ace0267a97bd3b22b",
                "fragment-boundary.patch": "5692b2eb0e691e4615bb5ce8c091f163f525ad8369c744bf3aa01de803d5f887"}
    observed = {"installation": installed}
    ready = False
    if installed:
        directory = Path(installed["manifest"]).parent
        proof = read_json(directory / "lab-inputs.json")
        observed["patches"] = {name: sha256_file(directory / name) for name in expected}
        observed["upstream"] = proof["upstream"]
        if (proof["upstream"] == SOURCE and proof["binary_sha256"] == installed["sha256"]
                and observed["patches"] == expected):
            result = subprocess.run([installed["path"], "--help"], env=environment, capture_output=True, timeout=30)
            observed["help_exit"] = result.returncode
            ready = result.returncode == 0
    return capability("host.linux-ufs2", {"patches": expected, "upstream": SOURCE, "help_exit": 0}, observed, ready)


def cms_capabilities(host, environment, journal):
    """Apply Lurker's CMS minimums to the matching executable and library tested by the probe."""
    shared, *recipients = cms_probe.probe(host, environment, journal)
    library = shared["observed"].get("library") or {}
    version = library.get("version", "")
    match = re.match(r"^([0-9]+)\.([0-9]+)(?:\.|$)", version)
    release = tuple(map(int, match.groups())) if match else ()
    for row in [shared, *recipients]:
        minimum = (3, 0) if row is shared else (3, 6)
        required = ".".join(map(str, minimum))
        row["expected"]["minimum_openssl"] = required
        row["observed"]["openssl_version"] = version
        if release < minimum:
            row["status"] = "blocked"
            row["action"] = f"OpenSSL {required} or later and a matching libcrypto are required."
    return [shared, *recipients]


def native_capabilities(host, identity, owner, environment, journal, required):
    records = []

    def measure(names, probe):
        selected = required.intersection(names)
        if not selected:
            return
        try:
            results = probe()
            if isinstance(results, dict):
                results = [results]
            records.extend(row for row in results if row["id"] in selected)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            records.extend(capability(name, {"available": True}, {"error": str(error)}, False)
                           for name in sorted(selected))

    measure(["file.age-pq"], lambda: age_probe.probe(host, environment, journal))
    measure(["file.gnupg-passphrase", "file.gnupg-pq"], lambda: gnupg_probe.probe(host, environment, journal))
    measure(["file.cms-shared", "file.cms-mlkem-768", "file.cms-mlkem-1024"], lambda: cms_capabilities(host, environment, journal))
    if identity.system in {"Linux", "FreeBSD", "DragonFly"}:
        access = os.access("/dev/fuse", os.R_OK | os.W_OK)
        records.append(capability("fuse.device-access", {"accessible": True}, {"accessible": access}, access))
    if identity.system == "Linux":
        measure(["kernel.module." + name for name in linux_kernel.MODULES], lambda: linux_kernel.probe(identity, journal, required=required))
        measure(["host.linux-filesystem"], lambda: filesystem_helper(identity.system, environment))
        measure(["host.linux-ufs2"], lambda: corrected_driver(environment))
    elif identity.system == "FreeBSD":
        measure(["host.freebsd-guardian"], lambda: filesystem_helper(identity.system, environment))
    elif identity.system == "NetBSD":
        from lurker_lab.common.checks import netbsd_fuse_probe
        measure(["host.netbsd-fuse"], lambda: netbsd_fuse_probe.probe(host, environment, journal))
    elif identity.system == "Darwin":
        from lurker_lab.common import macos, macos_fuse
        measure([macos_fuse.MACFUSE3_RUNTIME], macos_fuse.runtime_capability)
        measure([name for name in required - {macos_fuse.MACFUSE3_RUNTIME} if name.startswith("macos.")],
                lambda: macos.capabilities(identity, host.tools["python"], desktop=False))
    elif identity.system == "DragonFly":
        from lurker_lab.common import dragonfly, dragonfly_mapper

        def mapper():
            observed = dragonfly_mapper.snapshot(identity)
            return capability("setting.dragonfly.device-mapper", dragonfly_mapper.EXPECTED, observed,
                              observed == dragonfly_mapper.EXPECTED)

        def fuse():
            observed = dragonfly.snapshot()
            return capability("setting.dragonfly.stock-fuse", dragonfly.EXPECTED, observed, observed == dragonfly.EXPECTED)

        measure(["setting.dragonfly.device-mapper"], mapper)
        measure(["setting.dragonfly.stock-fuse"], fuse)
    elif identity.system == "OpenBSD":
        from lurker_lab.common import openbsd_configuration as openbsd

        def memory_maps():
            observed = openbsd.snapshot(identity, owner)
            expected = {"allowkmem": "1", "at_boot": "1"}
            return capability("setting.openbsd.memory-maps", expected, observed,
                              all(observed.get(key) == value for key, value in expected.items()))

        measure(["setting.openbsd.memory-maps"], memory_maps)
    return records
