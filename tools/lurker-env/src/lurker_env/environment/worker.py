"""Execute one setup operation on its assigned native host."""

import os
import subprocess
import sys
import traceback
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from lurker_env.common import linux_kernel
from lurker_env.common.checks import age_probe, cms_probe, gnupg_probe
from lurker_env.common.control import Aborted, Gate
from lurker_env.common.dependencies import check_release
from lurker_env.common.inventory import Host
from lurker_env.common.layout import prepare_layout, tool_environment_paths
from lurker_env.common.lock import HostLock
from lurker_env.common.records import atomic_json, read_json, sha256_file
from lurker_env.common.source import checkout_source, observe_checkout, private_directory
from lurker_env.common.transport.jobs import start_worker
from lurker_env.common.transport.ssh import IDENTITY_PROBE, parse_identity

from . import activation, build_inputs, dmg_runtime, freebsd_guardian, linux_filesystem, sdks, tool_aliases
from .packages import observe as observe_packages
from .probes import capability, ntfs_fallback, probe_capabilities, tool_environment
from .profiles import select_tools
from .receipt_changes import compare as compare_capabilities
from .resources import measure as measure_resources


class LocalTransport:
    def run(self, argv):
        result = subprocess.run(argv, capture_output=True, timeout=60)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        return result


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class CheckProgress(list):
    """Publish observed check counts without changing their acceptance rules."""
    def __init__(self, values, job, gate=None):
        self.gate = gate
        super().__init__(values)
        self.path = job / "progress.json"
        self.publish()

    def publish(self):
        if self.gate:
            self.gate.checkpoint()
        ready = sum(item.get("status") == "ready" for item in self)
        atomic_json(self.path, {"detail": f"Checks · {len(self)} checked, {ready} ready", "current": len(self)})

    def append(self, value):
        super().append(value)
        self.publish()

    def extend(self, values):
        super().extend(values)
        self.publish()


def execute(request, job):
    host = Host(**request["host"]).native()
    raw = subprocess.check_output(["/bin/sh", "-c", IDENTITY_PROBE])
    identity = parse_identity(host, raw)
    if identity.record() != request["identity"]:
        raise ValueError("native host identity changed after dispatch")
    profile = request["profile"]
    check_release(profile, identity)
    if profile["id"] != host.id:
        raise ValueError("setup profile belongs to a different host")
    host = replace(host, tools=select_tools(profile, host.tools) |
                   {"python": request["python"], "git": request["git"]})
    lock = HostLock(LocalTransport(), identity, request["token"], request["operation"])
    lock_owner = lock.acquire()
    gate = Gate(job) if request.get("managed") else None
    try:
        if gate:
            gate.checkpoint()
        return run_locked(request, job, host, identity, profile, lock, lock_owner, gate)
    except Aborted as error:
        lock.release()
        return {"status": "aborted", "reason": str(error), "lock_retained": False}


def run_locked(request, job, host, identity, profile, lock, lock_owner, gate):
    roots = host.resolved_roots(identity.home)
    prepare_layout(roots, "temp_root", "cache_root")
    previous_path = Path(roots["result_root"]) / "latest-setup.json"
    previous = read_json(previous_path) if previous_path.exists() else None
    receipt_identity = {
        "schema": 1, "action": request["action"], "operation": request["operation"], "host_id": host.id,
        "identity": identity.record(), "tools_commit": request["tools_commit"], "tools_sha256": request["tools_sha256"],
        "source": request.get("source"), "inventory_sha256": request["inventory_sha256"], "profile_sha256": profile["sha256"],
    }
    capacity, resource_capabilities = measure_resources(roots, identity.system, host.build_jobs, request["reserve_bytes"])
    atomic_json(job / "capacity.json", capacity)
    if any(record["status"] != "ready" for record in resource_capabilities):
        receipt = receipt_identity | {
            "status": "blocked", "changes": request["bootstrap_changes"],
            "reason": "insufficient or unverified native capacity", "capacity": capacity,
            "capabilities": resource_capabilities, "required_bytes": request["reserve_bytes"],
        }
        atomic_json(job / "receipt.json", receipt)
        lock.release()
        return {"status": "blocked", "receipt": receipt, "receipt_sha256": sha256_file(job / "receipt.json")}
    environment = tool_environment(host, profile)
    os.environ.update(PATH=environment["PATH"], RUSTUP_AUTO_INSTALL="0", GOTOOLCHAIN="local")
    lockfile, missing = observe_packages(profile)
    atomic_json(job / "dependency-lock.json", lockfile)
    changes = []
    capabilities = CheckProgress(resource_capabilities, job, gate)
    details = evaluate(host, identity, profile, request, job, lockfile, previous, changes, capabilities,
                       lock=lock, lock_owner=lock_owner)
    if request["action"] == "verify":
        stable = ("host_id", "system", "arch", "machine", "uid", "home")
        matching = (previous is not None and previous["profile_sha256"] == profile["sha256"]
                    and all(previous["identity"][key] == request["identity"][key] for key in stable))
        capabilities.append(capability("receipt.identity", {"matching": True}, {"matching": matching}, matching,
                                       "Apply setup for the current host identity and profile."))
        if matching:
            prior = previous.get("dependency_lock", {})
            for name, before, after in (
                ("package_changes", prior.get("packages", {}), lockfile["packages"]),
                ("toolchain_changes", previous.get("toolchains", {}), details["toolchains"]),
            ):
                details[name] = {key: {"before": before.get(key), "after": after.get(key)}
                                 for key in sorted(before.keys() | after.keys()) if before.get(key) != after.get(key)}
    if gate:
        gate.checkpoint()
    blocked = [record["id"] for record in capabilities if record["status"] == "blocked"]
    receipt = receipt_identity | {
        "dependency_lock_sha256": sha256_file(job / "dependency-lock.json"),
        "dependency_lock": lockfile, **details, "changes": request["bootstrap_changes"] + changes,
        "capacity": capacity, "capabilities": capabilities,
        "missing_packages": missing,
        "status": "blocked" if blocked or missing else "ready",
    }
    if previous:
        receipt["previous_sha256"] = sha256_file(previous_path)
        receipt.update(compare_capabilities(previous.get("capabilities", []), capabilities))
    atomic_json(job / "receipt.json", receipt)
    output = private_directory(Path(roots["result_root"]) / "setup" / request["operation"])
    atomic_json(output / "receipt.json", receipt)
    if request["action"] == "apply":
        atomic_json(previous_path, receipt)
    lock.release()
    return {"status": receipt["status"], "receipt": receipt, "receipt_sha256": sha256_file(job / "receipt.json")}


def evaluate(host, identity, profile, request, job, lockfile, previous, changes, capabilities, *, lock, lock_owner):
    """Evaluate native requirements after reading the installed packages."""
    roots = host.resolved_roots(identity.home)
    host = replace(host, tools=select_tools(profile, request['host']['tools']) |
                   {name: request[name] for name in ('python', 'git') if request[name]})
    if request["action"] != "doctor":
        atomic_json(job / "progress.json", {"detail": "Check installed toolchains", "step": "Check installed toolchains"})
    host, sdk_capabilities, toolchains = sdks.inspect(host, profile, job)
    alias_changes, alias_capability, alias_directory = tool_aliases.prepare(
        host, roots["cache_root"], job, apply=request["action"] == "apply")
    changes.extend(alias_changes)
    environment = tool_environment(host, profile, alias_directory)
    os.environ.update(PATH=environment["PATH"], RUSTUP_AUTO_INSTALL="0", GOTOOLCHAIN="local")
    capabilities.extend(sdk_capabilities)
    capabilities.append(alias_capability)
    desktop = profile["desktop_tests"]
    settings = {}
    if host.id == "gentoo":
        from .portage_packages import missing_use
        missing = missing_use(profile["portage_use"])
        capabilities.append(capability("setting.gentoo.use-flags", {"missing": []}, {"missing": missing},
                                       not missing, "Run Apply to install the missing Gentoo package features."))
    if desktop and host.id in ("dragonflybsd", "netbsd", "openbsd"):
        from . import x11_directory
        socket_dir = x11_directory.snapshot()
        name = "dragonfly" if host.id == "dragonflybsd" else host.id
        capabilities.append(capability(f"setting.{name}.x11-directory", x11_directory.EXPECTED, socket_dir,
                                       socket_dir == x11_directory.EXPECTED, "Run the package playbook to set X11 permissions."))
    if host.id == "freebsd":
        from . import freebsd
        native_changes, settings = freebsd.prepare(identity, job, apply=request["action"] == "apply")
        changes.extend(native_changes)
    if host.id == "dragonflybsd":
        from . import dragonfly_mapper
        mapper_changes, mapper = dragonfly_mapper.prepare(identity, job, apply=request['action'] == 'apply')
        changes.extend(mapper_changes)
        capabilities.append(capability(
            'setting.dragonfly.device-mapper', dragonfly_mapper.EXPECTED, mapper, mapper == dragonfly_mapper.EXPECTED,
            'Supply the stock DragonFly device mapper and its crypt and linear kernel targets.'))
    if host.id == "netbsd":
        from . import netbsd
        if request["action"] != "doctor":
            atomic_json(job / "progress.json", {"detail": "Configure /dev/puffs and /dev/putter access",
                                               "step": "Configure /dev/puffs and /dev/putter access"})
        native_changes, settings = netbsd.prepare(identity, job, apply=request["action"] == "apply", desktop=desktop)
        changes.extend(native_changes)
        capabilities.append(netbsd.desktop_capability(desktop=desktop))
    if desktop and host.id == "openbsd":
        from . import openbsd
        apply = request["action"] == "apply"
        xvfb_changes, executable = openbsd.prepare_xvfb(identity, job, apply=apply, owner=lock_owner)
        changes.extend(xvfb_changes)
        capabilities.append(capability("desktop.openbsd-xvfb", True, executable, executable,
                                       "Install Xvfb from the OpenBSD xserv set or run Apply on the target."))
    if host.id == "openbsd" and request["action"] == "doctor":
        from lurker_env.common.openbsd_configuration import memory_configuration
        path = Path("/etc/sysctl.conf")
        at_boot, _ = memory_configuration(path.read_bytes() if path.is_file() else b"")
        live = subprocess.check_output(["/sbin/sysctl", "-n", "kern.allowkmem"], text=True, timeout=30)
        settings = {"at_boot": at_boot, "allowkmem": live.strip()}
    elif host.id == "openbsd":
        from . import openbsd
        native_changes, settings = openbsd.prepare(
            identity, job, apply=request["action"] == "apply", owner=lock_owner,
            allow_memory_maps=request.get("setup_openbsd_memory_maps", False))
        changes.extend(native_changes)
    destination = Path(roots["source_root"]) / "development"
    checkout = None
    if request["action"] == "apply":
        if request.get("managed"):
            Gate(job).checkpoint()
        private_directory(destination.parent)
        existed = destination.exists()
        checkout = checkout_source(request["bundle_path"], destination, request["source"],
                                   git_path=request["git"], development=True)
        if not existed:
            changes.append({"id": "development-checkout", "owner": identity.uid, "before": None,
                            "observed": checkout, "status": "ready"})
    elif request["git"]:
        requested = (previous.get("checkout") or {}).get("requested_commit") if previous else None
        checkout = observe_checkout(destination, requested, request["git"])
    # The first Apply must see the permissions and headers it just installed.
    capabilities.extend(probe_capabilities(host, identity, profile, alias_directory))
    exported = {"PATH": environment["PATH"]}
    if host.id == "gentoo" and environment.get("LURKER_GO_LICENSE_DIR"):
        exported["LURKER_GO_LICENSE_DIR"] = environment["LURKER_GO_LICENSE_DIR"]
    if host.id == "fedora":
        license_record = next((record for record in sdk_capabilities if record["id"] == "sdk.go-runtime-license"), None)
        notices = license_record["observed"].get("native_notices") if license_record else None
        if notices:
            exported["LURKER_GO_LICENSE_DIR"] = notices["directory"]
    java = next((record for record in capabilities if record["id"] == "tool.java"), None)
    if java:
        home = java["observed"].get("java_home")
        ready = bool(home) and Path(home).is_absolute() and (Path(home) / "bin/javac").is_file()
        capabilities.append(capability("build.java-home", {"complete_jdk": True}, {"path": home}, ready,
                                       "Select a complete native JDK for the Java backend build."))
        if ready:
            exported["JAVA_HOME"] = home
    for name in ("CARGO_HOME", "RUSTUP_HOME", "UV_PYTHON_INSTALL_DIR", "UV_CACHE_DIR"):
        if name in os.environ:
            exported[name] = os.environ[name]
    exported.update(tool_environment_paths(roots))
    prerequisites = {}
    if identity.system == "Darwin":
        packaging = dmg_runtime.inspect(request["python"], roots["cache_root"], environment)
        prerequisites["macos-dmg-runtime"] = packaging["observed"]
        capabilities.append(packaging)
    if identity.system in ("Linux", "FreeBSD"):
        observed_capabilities = {record["id"]: record for record in capabilities}
        build_source, build_source_record = None, None
        build_environment = environment | exported
        environment_names = ("CC", "CXX", "AR", "LD", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS",
                             "RUSTFLAGS", "RUSTDOCFLAGS", "CARGO_ENCODED_RUSTFLAGS", "MAKEFLAGS", "PKG_CONFIG_PATH")
        context = {"profile_sha256": profile["sha256"], "packages": lockfile["packages"], "toolchains": toolchains,
                   "environment": {name: build_environment[name] for name in environment_names if name in build_environment},
                   "platform": {name: identity.record()[name] for name in ("system", "arch", "release", "distribution", "distribution_release")}}
        if identity.system == "Linux":
            recipes = ((linux_filesystem, {"tool.cc", "tool.c++", "tool.python", "tool.make", "tool.perl", "tool.pkg-config", "headers.fuse3", "tool.readelf"}),)
        else:
            recipes = ((freebsd_guardian, {"tool.gcc14", "tool.python", "tool.make", "tool.pkg-config", "tool.readelf"}),)
        for module, required in recipes:
            label = "Prepare FreeBSD filesystem helper" if identity.system == "FreeBSD" else "Prepare Linux filesystem helper"
            if request["action"] != "doctor":
                atomic_json(job / "progress.json", {"detail": label, "step": label})
            blocked_build = sorted(name for name in required if observed_capabilities.get(name, {}).get("status") != "ready")
            if blocked_build:
                capabilities.append(capability("host." + module.ROLE, {"build_inputs": "ready"},
                                               {"blocked": blocked_build}, False, "Restore the required native build tools."))
                continue
            if request["action"] == "apply" and build_source is None:
                build_source, build_source_record = build_inputs.checkout(request, roots["source_root"])
            expected = previous.get("prerequisites", {}).get(module.ROLE) if previous else None
            native_changes, native_capability, native_record = module.prepare(
                host, identity, roots, build_source, build_source_record, context, build_environment, lock_owner, job,
                apply=request["action"] == "apply", expected=expected)
            prerequisites[module.ROLE] = native_record
            changes.extend(native_changes)
            capabilities.append(native_capability)
    if identity.system == "Linux":
        # Stable Setup observes vendor modules only. Optional ZFS is checked
        # on demand. No host kernel build, patched drivers or UFS formatter.
        required = {"kernel.module." + name for name in
                    ("dm_crypt", "btrfs", "ext4", "xfs", "exfat", "vfat", "fuse", "ntfs3")}
        for row in linux_kernel.probe(identity, job, required=required):
            if row["id"] == "kernel.module.ntfs3" and row["status"] != "ready":
                row = ntfs_fallback(row)
            capabilities.append(row)
    if desktop and host.id == "gentoo":
        from . import gentoo_wtype
        capabilities.append(gentoo_wtype.probe(environment))
    capabilities.append(age_probe.probe(host, environment, job))
    # The native probes retain PQ observations for diagnosis. Only the
    # dedicated recipient cases require them when QA checks the host.
    file_checks = gnupg_probe.probe(host, environment, job) + cms_probe.probe(host, environment, job)
    pq_checks = {"file.gnupg-pq", "file.cms-mlkem-768", "file.cms-mlkem-1024"}
    capabilities.extend(check for check in file_checks if check["id"] not in pq_checks)
    destination = Path(roots["source_root"]) / "development"
    if destination.is_dir() and request["git"]:
        development_environment = dict(exported)
        if identity.system == "Darwin" and packaging["status"] == "ready":
            development_environment["PYTHONPATH"] = packaging["observed"]["site"]
            development_environment["PYTHONDONTWRITEBYTECODE"] = "1"
        activation_changes, activation_capability = activation.prepare(
            destination, development_environment, roots["cache_root"], job, apply=request["action"] == "apply")
        changes.extend(activation_changes)
        capabilities.append(activation_capability)
    else:
        capabilities.append(capability("development.activation", {"checkout": True}, {"path": str(destination)}, False,
                                       "Apply setup to create the development clone and its activation file."))
    if host.id == "freebsd":
        for name, expected in freebsd.EXPECTED.items():
            capabilities.append(capability("setting.freebsd." + name, expected, settings[name],
                                           settings[name] == expected, "Apply the managed FreeBSD setup settings."))
    if host.id == "macos":
        from lurker_env.common import macos, macos_fuse
        if request["action"] != "doctor":
            from . import homebrew_bootstrap
            brew = homebrew_bootstrap.inspect()
            capabilities.append(capability("macos.homebrew", {"prefix": "/opt/homebrew"}, brew,
                                           brew["state"] == "ready", "Check the native Homebrew installation."))
        python = toolchains.get('tools', {}).get('python')
        if not python:
            python = next((item['observed'].get('path') for item in capabilities if item['id'] == 'tool.python'), None)
        capabilities.extend(macos.capabilities(identity, python, desktop=desktop))
        capabilities.append(macos_fuse.build_capability())
        capabilities.append(macos_fuse.runtime_capability())
    if host.id == "netbsd":
        capabilities.append(netbsd.puffs_capability(settings))
    if host.id == "openbsd":
        action = ("Reboot the assigned OpenBSD QA guest, then verify setup." if settings["at_boot"] == "1" else
                  "OpenBSD QA requires kern.allowkmem=1 at boot. To authorize Apply, set "
                  "setup_openbsd_memory_maps=true in site.toml. Then run Apply, reboot and verify.")
        capabilities.append(capability("setting.openbsd.memory-maps", {"allowkmem": "1", "at_boot": "1"}, settings,
                                       settings["allowkmem"] == "1" and settings["at_boot"] == "1",
                                       action))
    return {"toolchains": toolchains, "checkout": checkout, "settings": settings, "environment": exported,
            "prerequisites": prerequisites}


def main():
    request_path, root = map(Path, sys.argv[1:3])
    job = private_directory(root)
    start_worker(job)
    started = timestamp()
    try:
        request = read_json(request_path)
        result = execute(request, job)
    except Exception as error:
        traceback.print_exc()
        result = {"status": "failed", "reason": str(error), "lock_retained": True}
        try:
            result["step"] = read_json(job / "progress.json").get("step", "Check host requirements")
        except (OSError, ValueError):
            pass
    result.update(started=started, ended=timestamp())
    atomic_json(job / "terminal.json", result)
    return 1 if result["status"] == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
