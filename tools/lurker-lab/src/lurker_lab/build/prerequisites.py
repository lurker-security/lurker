"""Observe only the native tools and libraries needed for a full release."""

import os
from pathlib import Path
import re
import shutil
import subprocess

from lurker_lab.common.jobs import birth_signature
from lurker_lab.common.records import sha256_file


PACKAGERS = {
    "archlinux": "makepkg", "debian": "dpkg-deb", "ubuntu": "dpkg-deb",
    "fedora": "rpmbuild", "opensuse": "rpmbuild", "gentoo": "emerge",
    "freebsd": "pkg", "dragonflybsd": "pkg", "netbsd": "pkg_create",
    "openbsd": "pkg_create", "macos": "hdiutil",
}
LINUX_HEADERS = ("fuse", "fuse3", "xkbcommon", "xkbcommon-x11", "wayland-client", "fontconfig")
COMMANDS = {"python": "python3", "maven": "mvn"}
VERSION_ARGS = {
    "go": ["version"], "java": ["-version"],
    "bash": ["--noprofile", "--norc", "-c", 'echo "$BASH_VERSION"'],
}
VERSIONED = {"git", "python", "rustc", "cargo", "cc", "c++", "cmake", "make", "patch",
             "go", "maven", "java", "javac", "jlink", "uv", "jextract", "pkg-config", "bash"}


def required_tools(target):
    names = {"git", "python", "rustc", "cargo", "cc", "c++", "cmake", "make", "patch", "pkg-config"}
    if target not in {"netbsd", "openbsd"}:
        names.update({"go", "java", "javac", "jlink", "maven"})
    if target != "macos":
        names.add("readelf")
    if target in {"freebsd", "dragonflybsd", "netbsd", "openbsd"}:
        names.update({"ninja", "ldd"})
        if target in {"freebsd", "openbsd"}:
            names.update({"gmake", "yasm", "strip"})
        if target in {"netbsd", "openbsd"}:
            names.add("pkg_info")
        if target == "dragonflybsd":
            names.add("jextract")
        elif target == "netbsd":
            names.update({"bash", "nm"})
        elif target == "openbsd":
            names.add("uv")
    elif target == "macos":
        names.update({"uv", "clang", "xcrun", "otool", "lipo", "install_name_tool", "codesign", "diskutil"})
    else:
        names.update({"gcc", "g++", "strip", "uv"})
        if target == "archlinux":
            names.add("zstd")
    return names | {PACKAGERS[target]}


def _record(name, observed, ready, action):
    return {"id": name, "observed": observed, "status": "ready" if ready else "blocked",
            "action": "" if ready else action}


def _resolve(name, tools, environment):
    if name in tools:
        return tools[name]
    if name in {"javac", "jlink"} and environment.get("JAVA_HOME"):
        return str(Path(environment["JAVA_HOME"]) / "bin" / name)
    path = environment["PATH"]
    command = shutil.which(COMMANDS.get(name, name), path=path)
    if name == "readelf" and not command:
        command = shutil.which("llvm-readelf", path=path)
    return command


class ProbeTimeout(RuntimeError):
    """A probe exceeded its deadline. Keep the host lock and original child."""

    def __init__(self, process, output):
        self.process = process
        try:
            signature = birth_signature(process.pid, "UTC")
        except (OSError, subprocess.SubprocessError):
            signature = ""
        self.retained = {"kind": "process", "pid": process.pid, "signature": signature,
                         "signature_tz": "UTC", "reason": "timeout"}
        self.output = (output or b"")[:4000].decode(errors="replace")
        super().__init__(f"Build prerequisite probe timed out after 30 seconds (pid {process.pid}, {process.args[0]})")


def _probe(path, args, environment):
    argv = [str(path), *args]
    try:
        child = subprocess.Popen(argv, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        try:
            output, _ = child.communicate(timeout=30)
        except subprocess.TimeoutExpired as error:
            raise ProbeTimeout(child, error.output) from error
        return {"argv": argv, "exit": child.returncode, "version": output.decode(errors="replace").strip()[:4000]}
    except OSError as error:
        return {"argv": argv, "error": str(error)}


def _tool(name, path, environment):
    observed = {"command": name, "path": str(path) if path else None}
    if not path or not Path(path).is_absolute() or not Path(path).is_file() or not os.access(path, os.X_OK):
        return observed | {"error": "missing or non-executable"}, False
    try:
        observed.update(resolved=str(Path(path).resolve(strict=True)), sha256=sha256_file(path))
    except (OSError, RuntimeError) as error:
        return observed | {"error": str(error)}, False
    if name not in VERSIONED:
        return observed, True
    observed.update(_probe(path, VERSION_ARGS.get(name, ["--version"]), environment))
    if observed.get("exit") != 0:
        return observed, False
    version = observed["version"]
    if name == "go":
        match = re.search(r"\bgo(\d+)\.(\d+)\b", version)
        return observed | {"minimum": "1.26"}, bool(match and (int(match[1]), int(match[2])) >= (1, 26))
    if name == "bash":
        match = re.match(r"(\d+)\.", version)
        return observed | {"minimum": "5"}, bool(match and int(match[1]) >= 5)
    if name in {"java", "javac", "jlink"}:
        match = re.search(r'(?m)^(?:(?:openjdk|java) version "|javac )?(\d+)\b', version)
        if not match or int(match[1]) < 25:
            return observed | {"minimum": "25"}, False
        if name == "java":
            settings = _probe(path, ["-XshowSettings:properties", "-version"], environment)
            home = re.search(r"(?m)^\s*java\.home\s*=\s*(.+)$", settings.get("version", ""))
            observed["java_home"] = home[1].strip() if home and settings.get("exit") == 0 else None
            return observed, bool(observed["java_home"] and Path(observed["java_home"]).is_absolute())
        if name == "jlink":
            jmods = Path(path).resolve().parent.parent / "jmods/java.base.jmod"
            if not jmods.is_file():
                help_text = _probe(path, ["--help"], environment)
                enabled = (help_text.get("exit") == 0
                           and "Linking from run-time image enabled" in help_text["version"])
                return observed | {"runtime_image_linking": enabled}, enabled
    return observed, True


def check(host, identity, tools, environment):
    """Return ordered observations for the release worker, without provisioning the host."""
    target = host if isinstance(host, str) else host.id
    env = environment | {"LC_ALL": "C", "GOTOOLCHAIN": "local", "RUSTUP_AUTO_INSTALL": "0",
                         "PYTHONDONTWRITEBYTECODE": "1"}
    rows = []
    config = None
    for name in sorted(required_tools(target)):
        path = _resolve(name, tools, env)
        observed, ready = _tool(name, path, env)
        if ready and name == "java":
            env["JAVA_HOME"] = observed["java_home"]
        if ready and name == "pkg-config":
            config = path
        identifier = "build.packager" if name == PACKAGERS[target] else "tool." + name
        minimum = " " + observed["minimum"] + " or later" if "minimum" in observed else ""
        rows.append(_record(identifier, observed, ready, f"Provide a working native {name}{minimum} on {target}."))
    if config:
        if identity.system == "Linux":
            for library in LINUX_HEADERS:
                observed = _probe(config, ["--modversion", library], env)
                rows.append(_record("headers." + library, observed, observed.get("exit") == 0,
                                    f"Provide the {library} development files and pkg-config metadata."))
        elif identity.system in {"FreeBSD", "OpenBSD", "DragonFly"}:
            libraries = ["fuse"] if identity.system == "DragonFly" else ["fuse", "libpcsclite"]
            observed = _probe(config, ["--exists", *libraries], env)
            rows.append(_record("bsd-build-libraries", observed, observed.get("exit") == 0,
                                f"Provide the native development files for {' and '.join(libraries)}."))
    return rows
