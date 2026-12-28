"""Collect explicit tool and native access observations for setup receipts."""

import os
import re
import shutil
import subprocess
from pathlib import Path

from lurker_env.common.checks.probes import capability, resolve_tool, tool_environment
from lurker_env.common.recipes.component_proof import trusted_path
from lurker_env.common.recipes.release_profile import BSD_FILESYSTEM_TOOLS, TCPLAY_LIBRARY

from .sdk_inputs import JDK_MINIMUM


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


def ntfs_fallback(kernel):
    for directory in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
        path = Path(directory) / "ntfs-3g"
        if path.is_file() and os.access(path, os.X_OK):
            trusted_path(path)
            return capability("filesystem.ntfs", {"writable_driver": True},
                              {"path": str(path), "ntfs3": kernel["observed"]}, True)
    return kernel


def probe_capabilities(host, identity, profile, alias_directory=None):
    environment = tool_environment(host, profile, alias_directory)
    definitions = {
        "git": ["--version"], "python": ["--version"], "cc": ["--version"], "c++": ["--version"],
        "cargo": ["--version"], "rustc": ["--version"], "go": ["version"], "cmake": ["--version"],
        "maven": ["--version"], "make": ["--version"], "patch": ["--version"],
        "pkg-config": ["--version"], "gpg": ["--version"], "openssl": ["version"], "readelf": ["--version"],
    }
    engines = profile.get("directory_engines", ["gocryptfs", "cryfs", "cryptomator"])
    if identity.system in ("Linux", "Darwin") or (identity.system == "OpenBSD" and "cryfs" in engines):
        definitions["uv"] = ["--version"]
    if "gocryptfs" not in engines:
        definitions.pop("go")
    if "cryptomator" not in engines:
        definitions.pop("maven")
    if profile["rust"] == "rustup":
        definitions["rustup"] = ["--version"]
    if identity.system == "Darwin":
        definitions.pop("readelf")
    if identity.system == "Linux":
        definitions["perl"] = ["-v"]
        definitions["gpgv"] = ["--version"]
        definitions["gpgrt-config"] = ["gpg-error", "--version"]
    if identity.system == "FreeBSD":
        definitions["gcc14"] = ["--version"]
    probes = [tool_probe(name, host, environment, args) for name, args in definitions.items()]
    probes.append(tool_probe("direnv", host, environment, ["status", "--json"]))
    if identity.system == "DragonFly":
        library = Path(TCPLAY_LIBRARY)
        try:
            trusted_path(library)
            ready = library.is_file() and os.access(library, os.R_OK)
        except (ValueError, OSError):
            ready = False
        probes.append(capability("library.tcplay", {"path": TCPLAY_LIBRARY}, {"readable": ready}, ready,
                                 "Restore the native DragonFly libtcplay library."))
    native_tools = {"FreeBSD": ("/usr/local/sbin/pefs",), "DragonFly": ("/sbin/tcplay",)}
    for value in native_tools.get(identity.system, ()) + BSD_FILESYSTEM_TOOLS.get(identity.system, ()):
        path = Path(value)
        name = path.name
        observed = {"path": str(path)}
        try:
            trusted_path(path)
            ready = path.is_file() and os.access(path, os.X_OK)
        except (ValueError, OSError) as error:
            observed["error"] = str(error)
            ready = False
        probes.append(capability("tool." + name, {"executable": True}, observed, ready,
                                 f"Restore the native {name} utility."))
    if identity.system in ("FreeBSD", "DragonFly"):
        sqlite = tool_probe("python", host, environment, ["-I", "-B", "-c", "import sqlite3;print(sqlite3.sqlite_version)"])
        probes.append(capability("python.sqlite3", {"import": True}, sqlite["observed"], sqlite["status"] == "ready",
                                 "Provide the SQLite module for the selected Python interpreter."))
    if identity.system == "NetBSD":
        probes.append(tool_probe("bash", host, environment, ["--noprofile", "--norc", "-c", 'echo "$BASH_VERSION"'],
                                 minimum=int(profile["package_minimums"]["bash"])))
    java_tools = ("javac", "jlink") if "cryptomator" in engines else ()
    if java_tools:
        probes.append(tool_probe("java", host, environment, ["-version"], minimum=JDK_MINIMUM))
    for tool in java_tools:
        path = jdk_tool(tool, host, environment)
        args = ["-version"] if tool == "javac" else ["--version"]
        if path:
            from dataclasses import replace
            selected = replace(host, tools=dict(host.tools, **{tool: path}))
            probes.append(tool_probe(tool, selected, environment, args, minimum=JDK_MINIMUM))
        else:
            probes.append(capability("tool." + tool, {"minimum_major": JDK_MINIMUM}, {"path": None}, False,
                                     f"Select a complete JDK {JDK_MINIMUM} or later."))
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
    if identity.system in ("Linux", "FreeBSD"):
        device = Path("/dev/fuse")
        ready = device.is_char_device() and os.access(device, os.R_OK | os.W_OK)
        probes.append(capability("fuse.device-access", {"read": True, "write": True}, {"accessible": ready}, ready,
                                 "Check login read and write access to /dev/fuse. Preserve local device policy."))
    if identity.system == "Linux":
        for library in ("fuse", "fuse3", "xkbcommon", "xkbcommon-x11", "wayland-client", "fontconfig",
                        "libgcrypt", "libargon2", "json-c", "uuid", "devmapper", "popt", "gpg-error"):
            path = resolve_tool("pkg-config", host, environment)
            result = subprocess.run([path, "--modversion", library], env=environment, capture_output=True, text=True) if path else None
            ready = result is not None and result.returncode == 0
            probes.append(capability("headers." + library, {"exit": 0},
                                     {"exit": result.returncode, "version": result.stdout.strip()} if result else {}, ready,
                                     f"Install the native development package for {library}."))
    return probes
