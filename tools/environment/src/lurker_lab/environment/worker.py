"""Execute one setup operation on its assigned native host."""

from dataclasses import replace
from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
import sys
import traceback

from lurker_lab.common.layout import prepare_layout, tool_environment_paths
from lurker_lab.common.inventory import Host
from lurker_lab.common.transport.jobs import start_worker
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import checkout_source, observe_checkout, private_directory
from lurker_lab.common.transport.ssh import IDENTITY_PROBE, parse_identity
from lurker_lab.common import linux_kernel
from .packages import prepare_packages
from .package_checkpoint import prepare as prepare_package_stage
from .probes import capability, probe_capabilities, tool_environment
from .profiles import check_setup_release, for_python, load_profile, select_tools
from .receipt_changes import compare as compare_capabilities
from .resources import measure as measure_resources
from lurker_lab.common.checks import age_probe, cms_probe, gnupg_probe
from . import activation, build_inputs, freebsd_guardian, linux_filesystem, linux_ufs2, report_runtime, sdks, tool_aliases
from . import linux_drivers
from .linux_ufs_formatter import prepare_formatter


class LocalTransport:
    def run(self, argv):
        result = subprocess.run(argv, capture_output=True, timeout=60)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        return result


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def execute(request, job):
    host = Host(**request["host"])
    raw = subprocess.check_output(["/bin/sh", "-c", IDENTITY_PROBE])
    identity = parse_identity(host, raw)
    if identity.record() != request["identity"]:
        raise ValueError("native host identity changed after dispatch")
    profile = for_python(load_profile(host.id), sys.version_info)
    check_setup_release(profile, identity)
    if profile["sha256"] != request["profile_sha256"]:
        raise ValueError("setup profile differs from the frozen request")
    host = replace(host, tools=select_tools(profile, host.tools) |
                   {"python": request["python"], "git": request["git"]})
    lock = HostLock(LocalTransport(), identity, request["token"], request["operation"])
    lock_owner = lock.acquire()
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
    os.environ["PATH"] = environment["PATH"]
    native_configuration_changes, native_configuration_capabilities = [], []
    if host.id == 'gentoo':
        from . import portage_use
        native_configuration_changes, configured = portage_use.prepare(
            identity, job, apply=request['action'] == 'apply', owner=lock_owner)
        native_configuration_capabilities.append(capability(
            'setting.gentoo.use-flags', {'configured': True}, configured, configured['ready'],
            'Apply the scoped Gentoo X11, Wayland, and virtual-display configuration.'))
    lockfile, changes, missing = prepare_package_stage(
        request, profile | {"probe_host": host}, identity.sudo, job, package_prepare=prepare_packages)
    changes.extend(native_configuration_changes)
    capabilities = resource_capabilities + native_configuration_capabilities
    details = evaluate(host, identity, profile, request, job, lockfile, previous, changes, capabilities,
                       lock=lock, lock_owner=lock_owner)
    if request["action"] == "verify":
        matching = previous is not None and previous["identity"] == identity.record() and previous["profile_sha256"] == profile["sha256"]
        capabilities.append(capability("receipt.identity", {"matching": True}, {"matching": matching}, matching,
                                       "Apply setup for the current host identity and profile."))
        if matching:
            expected = previous["dependency_lock"]["packages"]
            observed = lockfile.get("observed_before", lockfile["packages"])
            capabilities.append(capability("packages.lock", expected, observed, expected == observed,
                                           "Reconcile changed native packages and apply setup again."))
            if lockfile.get("manager") == "pacman":
                expected_cohort = previous["dependency_lock"].get("cohort", {}).get("accepted")
                observed_cohort = lockfile["cohort"]["accepted"]
                capabilities.append(capability("packages.native-cohort", expected_cohort, observed_cohort,
                                               expected_cohort is not None and expected_cohort == observed_cohort,
                                               "Apply setup to accept the current complete native Arch package cohort."))
            expected_tools = previous.get("toolchains")
            capabilities.append(capability("toolchains.lock", expected_tools, details["toolchains"],
                                           expected_tools == details["toolchains"],
                                           "Reconcile changed user SDKs and apply setup again."))
    blocked = [record["id"] for record in capabilities if record["status"] == "blocked"]
    receipt = receipt_identity | {
        "dependency_lock_sha256": sha256_file(job / "dependency-lock.json"),
        "dependency_lock": lockfile, **details, "changes": request["bootstrap_changes"] + changes,
        "capacity": capacity, "capabilities": capabilities,
        "missing_packages": missing if request["action"] != "apply" else [],
        "status": "blocked" if blocked or (missing and request["action"] != "apply") else "ready",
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
    """Evaluate native requirements after the package inventory or installation."""
    roots = host.resolved_roots(identity.home)
    host = replace(host, tools=select_tools(profile, request['host']['tools']) |
                   {name: request[name] for name in ('python', 'git') if request[name]})
    host, sdk_changes, sdk_capabilities, toolchains = sdks.prepare(
        host, identity, profile, roots["cache_root"], job, apply=request["action"] == "apply",
        select_python="python" not in request["host"]["tools"])
    changes.extend(sdk_changes)
    alias_changes, alias_capability, alias_directory = tool_aliases.prepare(
        host, roots["cache_root"], job, apply=request["action"] == "apply")
    changes.extend(alias_changes)
    environment = tool_environment(host, profile, alias_directory)
    os.environ["PATH"] = environment["PATH"]
    capabilities.extend(sdk_capabilities)
    capabilities.append(alias_capability)
    settings = {}
    if host.id == "freebsd":
        from . import freebsd
        native_changes, settings = freebsd.prepare(identity, job, apply=request["action"] == "apply")
        changes.extend(native_changes)
    if host.id == "dragonflybsd":
        from . import dragonfly, dragonfly_mapper, x11_directory
        native_changes, settings = dragonfly.prepare(identity, job, apply=request["action"] == "apply")
        changes.extend(native_changes)
        mapper_changes, mapper = dragonfly_mapper.prepare(identity, job, apply=request['action'] == 'apply')
        changes.extend(mapper_changes)
        capabilities.append(capability(
            'setting.dragonfly.device-mapper', dragonfly_mapper.EXPECTED, mapper, mapper == dragonfly_mapper.EXPECTED,
            'Supply the stock DragonFly device mapper and its crypt and linear kernel targets.'))
        x11_changes, x11_settings = x11_directory.prepare(identity, job, apply=request['action'] == 'apply')
        changes.extend(x11_changes)
        capabilities.append(capability(
            'setting.dragonfly.x11-directory', x11_directory.EXPECTED, x11_settings,
            x11_settings == x11_directory.EXPECTED, 'Apply the standard root-owned DragonFly X11 socket directory.'))
    if host.id == "netbsd":
        from . import netbsd, x11_directory
        native_changes, settings = netbsd.prepare(identity, job, apply=request["action"] == "apply")
        changes.extend(native_changes)
        capabilities.append(netbsd.desktop_capability())
        x11_changes, x11_settings = x11_directory.prepare(identity, job, apply=request['action'] == 'apply')
        changes.extend(x11_changes)
        capabilities.append(capability(
            'setting.netbsd.x11-directory', x11_directory.EXPECTED, x11_settings,
            x11_settings == x11_directory.EXPECTED, 'Apply the standard root-owned NetBSD X11 socket directory.'))
    if host.id == "openbsd" and request["action"] == "doctor":
        from lurker_lab.common.openbsd_configuration import memory_configuration
        path = Path("/etc/sysctl.conf")
        at_boot, _ = memory_configuration(path.read_bytes() if path.is_file() else b"")
        live = subprocess.check_output(["/sbin/sysctl", "-n", "kern.allowkmem"], text=True, timeout=30)
        settings = {"at_boot": at_boot, "allowkmem": live.strip()}
    elif host.id == "openbsd":
        from . import openbsd
        native_changes, settings = openbsd.prepare(identity, job, apply=request["action"] == "apply", owner=lock_owner)
        changes.extend(native_changes)
    destination = Path(roots["source_root"]) / "development"
    checkout = None
    if request["action"] == "apply":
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
    if host.id == "debian":
        from . import debian_headers
        changes.extend(debian_headers.prepare(identity, job, apply=request["action"] == "apply"))
    if host.id == "fedora":
        from . import fedora_headers
        changes.extend(fedora_headers.prepare(identity, job, apply=request["action"] == "apply"))
    if host.id == 'opensuse':
        from . import opensuse_headers
        native_changes, settings['kernel_headers'] = opensuse_headers.prepare(
            identity, job, lock, lock_owner, apply=request['action'] == 'apply',
            expected=(previous or {}).get('settings', {}).get('kernel_headers'))
        changes.extend(native_changes)
        header_settings = settings['kernel_headers']
        capabilities.append(capability(
            'kernel.header-packages', {'managed_packages': 'unchanged'},
            {'packages': header_settings['package_state'], 'cohort': header_settings.get('observed_cohort', header_settings.get('cohort'))},
            header_settings['packages_ready'], 'Restore the frozen native kernel development packages.'))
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
    reporting, report_changes, report_capability = report_runtime.prepare(
        host, identity, profile, roots["cache_root"], job, apply=request["action"] == "apply",
        packages_sha256=report_runtime.package_fingerprint(lockfile))
    changes.extend(report_changes)
    capabilities.append(report_capability)
    prerequisites = {"report-runtime": reporting}
    if identity.system == "Darwin":
        packaging, packaging_changes, packaging_capability = report_runtime.prepare(
            host, identity, profile, roots["cache_root"], job, apply=request["action"] == "apply",
            packages_sha256=report_runtime.package_fingerprint(lockfile), kind="macos-dmg")
        prerequisites["macos-dmg-runtime"] = packaging
        changes.extend(packaging_changes)
        capabilities.append(packaging_capability)
    if identity.system in ("Linux", "FreeBSD"):
        observed_capabilities = {record["id"]: record for record in capabilities}
        build_source, build_source_record = None, None
        build_environment = environment | exported
        environment_names = ("CC", "CXX", "AR", "LD", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS",
                             "RUSTFLAGS", "RUSTDOCFLAGS", "CARGO_ENCODED_RUSTFLAGS", "MAKEFLAGS", "PKG_CONFIG_PATH")
        context = {"profile_sha256": profile["sha256"], "packages": lockfile["packages"], "toolchains": toolchains,
                   "environment": {name: build_environment[name] for name in environment_names if name in build_environment},
                   "platform": {name: identity.record()[name] for name in ("system", "arch", "release", "distribution", "distribution_release")}}
        if "cohort" in lockfile:
            context["native_cohort"] = lockfile["cohort"]["accepted"]
        if identity.system == "Linux":
            recipes = ((linux_filesystem, {"tool.cc", "tool.c++", "tool.python", "tool.make", "tool.pkg-config", "headers.fuse3", "tool.readelf"}),
                       (linux_ufs2, {"tool.cc", "tool.cargo", "tool.rustc", "tool.pkg-config", "headers.fuse3"}))
        else:
            recipes = ((freebsd_guardian, {"tool.gcc14", "tool.python", "tool.make", "tool.pkg-config", "tool.readelf"}),)
        for module, required in recipes:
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
        drivers = linux_kernel.probe(identity, job)
        driver_changes, drivers = linux_drivers.prepare(
            host, identity, roots, build_source, build_environment, lock_owner, job, drivers)
        changes.extend(driver_changes)
        capabilities.extend(drivers)
        formatter_changes, formatter_capability = prepare_formatter(
            host, identity, roots, environment, lock_owner, job, apply=request["action"] == "apply",
        )
        changes.extend(formatter_changes)
        capabilities.append(formatter_capability)
    if host.id == "gentoo":
        from . import gentoo_wtype
        native_changes, wtype = gentoo_wtype.prepare(
            identity, roots, environment, lock_owner, job, apply=request["action"] == "apply")
        changes.extend(native_changes)
        capabilities.append(wtype)
    capabilities.append(age_probe.probe(host, environment, job))
    # The native probes retain PQ observations for diagnosis. Only the
    # dedicated recipient cases require them when QA checks the host.
    file_checks = gnupg_probe.probe(host, environment, job) + cms_probe.probe(host, environment, job)
    pq_checks = {"file.gnupg-pq", "file.cms-mlkem-768", "file.cms-mlkem-1024"}
    capabilities.extend(check for check in file_checks if check["id"] not in pq_checks)
    destination = Path(roots["source_root"]) / "development"
    if destination.is_dir() and request["git"]:
        development_environment = dict(exported)
        if identity.system == "Darwin" and packaging and packaging_capability["status"] == "ready":
            development_environment["PYTHONPATH"] = packaging["site"]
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
        from lurker_lab.common import macos
        if request["action"] != "doctor":
            from . import homebrew_bootstrap
            brew = homebrew_bootstrap.inspect()
            capabilities.append(capability("macos.homebrew", {"prefix": "/opt/homebrew"}, brew,
                                           brew["state"] == "ready", "Check the native Homebrew installation."))
        python = toolchains.get('tools', {}).get('python')
        if not python:
            python = next((item['observed'].get('path') for item in capabilities if item['id'] == 'tool.python'), None)
        capabilities.extend(macos.capabilities(identity, python))
    if host.id == "dragonflybsd":
        capabilities.append(capability(
            "setting.dragonfly.stock-fuse", dragonfly.EXPECTED, settings, settings == dragonfly.EXPECTED,
            "Use a DragonFly kernel with writable stock fuse.ko (6.5-DEVELOPMENT), then run Apply."))
    if host.id == "netbsd":
        capabilities.append(capability("setting.netbsd.puffs", netbsd.EXPECTED, settings,
                                       settings == netbsd.EXPECTED, "Apply the native NetBSD puffs setup settings."))
    if host.id == "openbsd":
        capabilities.append(capability("setting.openbsd.memory-maps", {"allowkmem": "1", "at_boot": "1"}, settings,
                                       settings["allowkmem"] == "1" and settings["at_boot"] == "1",
                                       "Apply the native map inspection setting, reboot the assigned VM, then verify setup."))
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
    result.update(started=started, ended=timestamp())
    atomic_json(job / "terminal.json", result)
    return 1 if result["status"] == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
