"""Collect explicit tool and native access observations for setup receipts."""

import os
from pathlib import Path
import re
import shutil
import subprocess


def tool_environment(host, profile=None, alias_directory=None):
    home = Path.home()
    directories = [str(Path(path).parent) for path in host.tools.values()]
    if alias_directory:
        directories.insert(0, str(alias_directory))
        if profile and profile.get("id") == "netbsd":
            rustc = Path(host.tools.get("rustc", ""))
            if rustc.is_absolute() and rustc.name == "rustc":
                # The NetBSD loader resolves $ORIGIN from the invoked path.
                # Use the toolchain directory before its symlinks for Rust tools.
                directories.insert(0, str(rustc.parent))
    directories += [str(home / ".local/bin"), str(home / ".cargo/bin")]
    if profile:
        directories += [str(home) + path[1:] if path.startswith("~/") else path
                        for path in profile.get("tool_search", [])]
    directories += ["/opt/homebrew/bin",
                    "/opt/homebrew/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/pkg/bin",
                    "/usr/pkg/sbin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    environment = dict(os.environ, PATH=os.pathsep.join(dict.fromkeys(directories)), LC_ALL="C")
    for name in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH"):
        environment.pop(name, None)
    return environment


def resolve_tool(name, host, environment):
    configured = host.tools.get(name)
    if configured:
        return configured if Path(configured).is_file() and os.access(configured, os.X_OK) else None
    path = shutil.which({"maven": "mvn", "python": "python3"}.get(name, name), path=environment["PATH"])
    if name == "readelf" and not path:
        path = shutil.which("llvm-readelf", path=environment["PATH"])
    return path


def capability(name, expected, observed, ready, action=""):
    return {"id": name, "probe": name + "/1", "expected": expected, "observed": observed,
            "status": "ready" if ready else "blocked", "action": "" if ready else action}


def tool_probe(name, host, environment, args, *, minimum=None):
    path = resolve_tool(name, host, environment)
    observed = {"path": path}
    ready = False
    if path:
        try:
            result = subprocess.run([path, *args], capture_output=True, text=True, env=environment, timeout=30)
            observed.update(exit=result.returncode, version=(result.stdout + result.stderr).strip()[:4000])
            ready = result.returncode == 0
            if minimum is not None:
                match = re.search(r"(?:version\s+)?[\"']?(\d+)(?:[.](\d+))?", observed["version"])
                ready = ready and bool(match) and int(match[1]) >= minimum
            if name == "java" and ready:
                settings = subprocess.run([path, "-XshowSettings:properties", "-version"], capture_output=True,
                                          text=True, env=environment, timeout=30)
                home = re.search(r"^\s*java[.]home\s*=\s*(.+)$", settings.stdout + settings.stderr, re.MULTILINE)
                observed["java_home"] = home[1].strip() if settings.returncode == 0 and home else None
        except (OSError, subprocess.TimeoutExpired) as error:
            observed["error"] = str(error)
    expected = {"exit": 0}
    if minimum is not None:
        expected["minimum_major"] = minimum
    return capability("tool." + name, expected, observed, ready, f"Install or configure the native {name} tool.")


def jdk_tool(name, host, environment):
    java = resolve_tool("java", host, environment)
    if java:
        sibling = Path(java).resolve().parent / name
        if sibling.is_file() and os.access(sibling, os.X_OK):
            return str(sibling)
    if "java" not in host.tools:
        return shutil.which(name, path=environment["PATH"])
    return None


def probe_capabilities(host, identity, profile, alias_directory=None):
    environment = tool_environment(host, profile, alias_directory)
    definitions = {
        "git": ["--version"], "python": ["--version"], "cc": ["--version"], "c++": ["--version"],
        "cargo": ["--version"], "rustc": ["--version"], "go": ["version"], "cmake": ["--version"],
        "maven": ["--version"], "make": ["--version"], "patch": ["--version"],
        "pkg-config": ["--version"], "gpg": ["--version"], "openssl": ["version"], "readelf": ["--version"],
    }
    engines = profile.get("directory_engines", ["gocryptfs", "cryfs", "cryptomator"])
    if identity.system == "OpenBSD" and "cryfs" in engines:
        definitions["uv"] = ["--version"]
    if "gocryptfs" not in engines:
        definitions.pop("go")
    if "cryptomator" not in engines:
        definitions.pop("maven")
    elif identity.system == "DragonFly":
        definitions["jextract"] = ["--version"]
    if profile["rust"] == "rustup":
        definitions["rustup"] = ["--version"]
    if identity.system == "FreeBSD":
        definitions["gcc14"] = ["--version"]
    probes = [tool_probe(name, host, environment, args) for name, args in definitions.items()]
    java_tools = ("javac", "jlink") if "cryptomator" in engines else ()
    if java_tools:
        probes.append(tool_probe("java", host, environment, ["-version"], minimum=25))
    for tool in java_tools:
        path = jdk_tool(tool, host, environment)
        args = ["-version"] if tool == "javac" else ["--version"]
        if path:
            from dataclasses import replace
            selected = replace(host, tools=dict(host.tools, **{tool: path}))
            probes.append(tool_probe(tool, selected, environment, args, minimum=25))
        else:
            probes.append(capability("tool." + tool, {"minimum_major": 25}, {"path": None}, False,
                                     "Select a complete JDK 25 or later."))
    native_package = {"apt": "dpkg-deb", "pacman": "makepkg", "dnf": "rpmbuild", "zypper": "rpmbuild",
                      "emerge": "emerge", "pkg": "pkg", "pkgin": "pkg_create", "pkg_add": "pkg_create",
                      "brew": "hdiutil"}[profile["manager"]]
    if identity.system == "OpenBSD":
        path = resolve_tool(native_package, host, environment)
        probes.append(capability("tool." + native_package, {"executable": True},
                                 {"path": path, "base_release": identity.release}, bool(path),
                                 "Restore the native OpenBSD package tools."))
    else:
        package_args = ["--version"]
        if native_package == "hdiutil":
            package_args = ["help"]
        if identity.system == "NetBSD":
            package_args = ["-V"]
        probes.append(tool_probe(native_package, host, environment, package_args))
    if identity.system in ("Linux", "FreeBSD", "DragonFly"):
        ready = os.access("/dev/fuse", os.R_OK | os.W_OK)
        probes.append(capability("fuse.device-access", {"read": True, "write": True}, {"accessible": ready}, ready,
                                 "Enable the native FUSE device for the login account."))
    if identity.system == "Linux":
        for library in ("fuse", "fuse3", "xkbcommon", "xkbcommon-x11", "wayland-client", "fontconfig"):
            path = resolve_tool("pkg-config", host, environment)
            result = subprocess.run([path, "--modversion", library], env=environment, capture_output=True, text=True) if path else None
            ready = result is not None and result.returncode == 0
            probes.append(capability("headers." + library, {"exit": 0},
                                     {"exit": result.returncode, "version": result.stdout.strip()} if result else {}, ready,
                                     f"Install the native development package for {library}."))
    return probes
