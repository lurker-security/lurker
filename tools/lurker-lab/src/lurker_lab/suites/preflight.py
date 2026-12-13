"""Check current host requirements under the test lock. Never provision a host."""

from dataclasses import replace
import os
from pathlib import Path
import subprocess

from lurker_lab.environment import go_sdk, java_sdk
from lurker_lab.environment.packages import package_adapter
from lurker_lab.environment.probes import capability, jdk_tool, resolve_tool, tool_environment, tool_probe
from lurker_lab.environment.profiles import check_release, select_tools
from lurker_lab.environment.sdk_steps import observe
from .host_capabilities import native_capabilities
from .macos_dmg_probe import packaging_runtime


ARGUMENTS = {"java": ["-version"], "openssl": ["version", "-a"]}
COMMANDS = {"maven": "mvn", "python": "python3"}
PACKAGE_TOOLS = {"apt": "dpkg-deb", "pacman": "makepkg", "dnf": "rpmbuild", "zypper": "rpmbuild",
                 "emerge": "emerge", "pkg": "pkg", "pkgin": "pkg_create", "pkg_add": "pkg_create", "brew": "hdiutil"}


def build_checks(host, profile, identity, environment):
    """Check the actual packager, version pins and headers used by the release build."""
    manager = profile["manager"]
    name = PACKAGE_TOOLS[manager]
    path = resolve_tool(name, host, environment)
    records = [capability("build.packager", {"command": name}, {"path": path}, bool(path))]
    pins = profile.get("package_pins", {})
    for package, version in sorted(pins.items()):
        try:
            actual = package_adapter(manager, identity.sudo, pins).installed(package)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            actual = {"error": str(error)}
        records.append(capability("package." + package, version, actual, actual == version))
    if identity.system == "Linux":
        config = resolve_tool("pkg-config", host, environment)
        for library in ("fuse", "fuse3", "xkbcommon", "xkbcommon-x11", "wayland-client", "fontconfig"):
            observed = observe(config, ["--modversion", library], environment)
            records.append(capability("headers." + library, {"exit": 0}, observed, observed.get("exit") == 0))
    return records


def observe_inputs(host, profile, identity, roots, owner, journal, python, tools, required, building):
    issues = []
    try:
        check_release(profile, identity)
    except ValueError as error:
        issues.append({"id": "host.release", "problem": str(error)})
    configured = select_tools(profile, host.tools)
    host = replace(host, tools=configured | {"python": python})
    base = tool_environment(host, profile)
    cache = Path(roots["cache_root"])
    # Also search already installed user SDKs. Never run a manager to fetch an SDK.
    sdk_dirs = [str(path) for pattern in ("age/*", "go/*/bin", "jdk/*/bin")
                for path in sorted((cache / "sdks").glob(pattern), reverse=True) if path.is_dir()]
    environment = {"HOME": identity.home, "PYTHONDONTWRITEBYTECODE": "1",
                   "PATH": os.pathsep.join([*sdk_dirs, base["PATH"]])}
    for name in ("CARGO_HOME", "RUSTUP_HOME", "UV_PYTHON_INSTALL_DIR", "UV_CACHE_DIR"):
        if name in base:
            environment[name] = base[name]
    if host.id == "gentoo" and base.get("LURKER_GO_LICENSE_DIR"):
        environment["LURKER_GO_LICENSE_DIR"] = base["LURKER_GO_LICENSE_DIR"]
    probes = environment | {"LC_ALL": "C", "GOTOOLCHAIN": "local", "RUSTUP_AUTO_INSTALL": "0"}
    selected, ready, inventory, records = {}, {}, [], []
    for name in sorted({"python", "git"} | tools):
        path = resolve_tool(name, host, probes)
        actual = (go_sdk.observe_go(path, probes, host.id) if name == "go"
                  else observe(path, ARGUMENTS.get(name, ["--version"]), probes))
        ready[name] = actual.get("exit") == 0 and bool(actual.get("sha256"))
        if not ready[name]:
            records.append(capability("tool." + name, {"exit": 0}, actual, False))
            continue
        selected[name] = path
        inventory.append({"name": name, "path": path, "sha256": actual["sha256"],
                          "version": actual["version"] or "version not reported"})
        if name == "go":
            observed = actual
            ready[name] = go_sdk.suitable(observed)
            records.append(capability("sdk.go", {"minimum": "1.26"}, observed, ready[name]))
            if "sdk.go-runtime-license" in required:
                notices = observed.get("native_notices")
                if notices:
                    environment["LURKER_GO_LICENSE_DIR"] = notices["directory"]
                records.append(capability("sdk.go-runtime-license", {"runtime_license": True},
                                          observed, go_sdk.usable(observed, True)))
        if name == "java":
            java = tool_probe("java", host, probes, ["-version"], minimum=25)
            home = java["observed"].get("java_home")
            ready[name] = java["status"] == "ready" and bool(home) and Path(home).is_absolute()
            records.append(java)
            for tool in ("javac", "jlink"):
                target = jdk_tool(tool, host, probes)
                if not target:
                    ready[name] = False
                    records.append(capability("tool." + tool, {"minimum_major": 25}, {"path": None}, False))
                    continue
                check = tool_probe(tool, replace(host, tools={tool: target}), probes, ["--version"], minimum=25)
                records.append(check)
                ready[name] &= check["status"] == "ready"
            if ready[name]:
                environment["JAVA_HOME"] = home
                if java_sdk.CAPABILITY in required:
                    result, ok = java_sdk.runtime_observation(host, probes, journal)
                    records.append(capability(java_sdk.CAPABILITY, {"runtime_image": True}, result, ok))

    # Give child processes exactly the selected commands, including gmake and gpatch.
    aliases = Path(journal) / "bin"
    aliases.mkdir(mode=0o700)
    for name, path in selected.items():
        command = COMMANDS.get(name, name)
        if Path(path).name != command or (name in configured and name not in {"rustc", "cargo"}):
            (aliases / command).symlink_to(path)
    environment["PATH"] = os.pathsep.join([str(aliases), environment["PATH"]])
    host = replace(host, tools=host.tools | selected)
    records.extend(native_capabilities(host, identity, owner, probes, journal, required))
    runtimes = {}
    if building:
        checks = build_checks(host, profile, identity, probes)
        records.extend(checks)
        records.append(capability("build.prerequisites", {"ready": True},
                                  {"blocked": [row["id"] for row in checks if row["status"] != "ready"]},
                                  all(row["status"] == "ready" for row in checks)))
        if identity.system == "Darwin":
            runtime = packaging_runtime(python, probes, cache)
            if runtime:
                runtimes["macos-dmg"] = runtime
    return {"schema": 1, "identity": identity.record(), "ready": not issues, "issues": issues,
            "tools": inventory, "selected": selected, "tool_ready": ready, "environment": environment,
            "capabilities": records, "build_runtimes": runtimes}
