"""Observe only the native tools and libraries needed for a full release."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from lurker_lab.common.commands import stop_group
from lurker_lab.common import macos_fuse
from lurker_lab.common.validation import seconds_left
from lurker_lab.common.transport.jobs import birth_signature
from lurker_lab.common.records import sha256_file
from lurker_lab.common.runtime_inputs import RUNTIMES, inputs as runtime_inputs


PACKAGERS = {
    "archlinux": "makepkg", "debian": "dpkg-deb", "ubuntu": "dpkg-deb",
    "fedora": "rpmbuild", "opensuse": "rpmbuild", "gentoo": None,
    "freebsd": "pkg", "dragonflybsd": "pkg", "netbsd": "pkg_create",
    "openbsd": "pkg_create", "macos": "hdiutil",
}
LINUX_HEADERS = ("fuse", "fuse3", "xkbcommon", "xkbcommon-x11", "wayland-client", "fontconfig",
                 "libgcrypt", "libargon2", "json-c", "uuid", "devmapper", "popt", "gpg-error")
COMMANDS = {"python": "python3", "maven": "mvn"}
VERSION_ARGS = {
    "go": ["version"], "java": ["-version"],
    "bash": ["--noprofile", "--norc", "-c", 'echo "$BASH_VERSION"'],
}
VERSIONED = {"git", "python", "rustc", "cargo", "cc", "c++", "cmake", "make", "patch",
             "go", "maven", "java", "javac", "jlink", "uv", "jextract", "pkg-config", "bash"}


def required_tools(target):
    names = {"git", "python", "rustc", "cargo", "cc", "c++", "cmake", "make", "patch", "pkg-config"}
    if target not in {"dragonflybsd", "netbsd", "openbsd"}:
        names.update({"go", "java", "javac", "jlink", "maven"})
    if target != "macos":
        names.add("readelf")
    if target in {"freebsd", "dragonflybsd", "netbsd", "openbsd"}:
        names.update({"ninja", "ldd"})
        if target in {"freebsd", "openbsd"}:
            names.update({"gmake", "yasm", "strip"})
        if target in {"netbsd", "openbsd"}:
            names.add("pkg_info")
        if target == "netbsd":
            names.update({"bash", "nm"})
        elif target == "openbsd":
            names.add("uv")
    elif target == "macos":
        names.update({"uv", "clang", "xcrun", "otool", "lipo", "install_name_tool", "codesign", "diskutil", "iconutil",
                      "ninja", "autoreconf", "clang-scan-deps", "gpg", "gpgv"})
    else:
        names.update({"gcc", "g++", "strip", "uv", "gpgv", "gpgrt-config"})
        if target == "archlinux":
            names.add("zstd")
    if PACKAGERS[target]:
        names.add(PACKAGERS[target])
    return names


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
        super().__init__(f"Build prerequisite probe timed out (pid {process.pid}, {process.args[0]})")


def _probe(path, args, environment, deadline=None):
    timeout = min(30, seconds_left(deadline) or 30)
    argv = [str(path), *args]
    try:
        child = subprocess.Popen(argv, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        try:
            output, _ = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            if deadline and stop_group(child):
                raise RuntimeError(f"Build prerequisite timed out ({path})") from error
            raise ProbeTimeout(child, error.output) from error
        return {"argv": argv, "exit": child.returncode, "version": output.decode(errors="replace").strip()[:4000]}
    except OSError as error:
        return {"argv": argv, "error": str(error)}


def _tool(name, path, environment, deadline, minimums):
    observed = {"command": name, "path": str(path) if path else None}
    if not path or not Path(path).is_absolute() or not Path(path).is_file() or not os.access(path, os.X_OK):
        return observed | {"error": "missing or non-executable"}, False
    try:
        observed.update(resolved=str(Path(path).resolve(strict=True)), sha256=sha256_file(path))
    except (OSError, RuntimeError) as error:
        return observed | {"error": str(error)}, False
    if name not in VERSIONED:
        return observed, True
    observed.update(_probe(path, VERSION_ARGS.get(name, ["--version"]), environment, deadline))
    if observed.get("exit") != 0:
        return observed, False
    version = observed["version"]
    if name in ("go", "bash"):
        minimum = str(minimums[name])
        match = re.search(r"\bgo(\d+\.\d+(?:\.\d+)?)\b" if name == "go" else r"^(\d+(?:\.\d+)+)", version)
        return observed | {"minimum": minimum}, bool(match and tuple(map(int, match[1].split("."))) >= tuple(map(int, minimum.split("."))))
    if name in {"java", "javac", "jlink"}:
        match = re.search(r'(?m)^(?:(?:openjdk|java) version "|javac )?(\d+)\b', version)
        observed["minimum"] = str(minimums["java"])
        if not match or int(match[1]) < int(minimums["java"]):
            return observed, False
        if name == "java":
            settings = _probe(path, ["-XshowSettings:properties", "-version"], environment, deadline)
            home = re.search(r"(?m)^\s*java\.home\s*=\s*(.+)$", settings.get("version", ""))
            observed["java_home"] = home[1].strip() if home and settings.get("exit") == 0 else None
            return observed, bool(observed["java_home"] and Path(observed["java_home"]).is_absolute())
        if name == "jlink":
            jmods = Path(path).resolve().parent.parent / "jmods/java.base.jmod"
            if not jmods.is_file():
                help_text = _probe(path, ["--help"], environment, deadline)
                enabled = (help_text.get("exit") == 0
                           and "Linking from run-time image enabled" in help_text["version"])
                return observed | {"runtime_image_linking": enabled}, enabled
    return observed, True


def check(host, identity, tools, environment, *, minimums, source=False, deadline=None):
    """Return ordered observations for the release worker, without provisioning the host."""
    target = host if isinstance(host, str) else host.id
    env = environment | {"LC_ALL": "C", "GOTOOLCHAIN": "local", "RUSTUP_AUTO_INSTALL": "0",
                         "PYTHONDONTWRITEBYTECODE": "1"}
    rows = []
    config = None
    names = required_tools(target)
    if source:
        names = {"python", "git", "rustc", "cargo", "cc", "make"}
    for name in sorted(names):
        path = _resolve(name, tools, env)
        observed, ready = _tool(name, path, env, deadline, minimums)
        if ready and name == "java":
            env["JAVA_HOME"] = observed["java_home"]
        if ready and name == "pkg-config":
            config = path
        identifier = "build.packager" if name == PACKAGERS[target] else "tool." + name
        minimum = " " + observed["minimum"] + " or later" if "minimum" in observed else ""
        action = f"Provide a working native {name}{minimum} on {target}."
        if not ready and name in {"cargo", "rustc"}:
            action += f" Checked {path or env['PATH']}."
        rows.append(_record(identifier, observed, ready, action))
    if config:
        if identity.system == "Linux":
            for library in LINUX_HEADERS:
                observed = _probe(config, ["--modversion", library], env, deadline)
                rows.append(_record("headers." + library, observed, observed.get("exit") == 0,
                                    f"Provide the {library} development files and pkg-config metadata."))
        elif identity.system in {"FreeBSD", "OpenBSD"}:
            libraries = ["fuse", "libpcsclite"]
            observed = _probe(config, ["--exists", *libraries], env, deadline)
            rows.append(_record("bsd-build-libraries", observed, observed.get("exit") == 0,
                                f"Provide the native development files for {' and '.join(libraries)}."))
    if identity.system == "Darwin" and not source:
        fuse = macos_fuse.build_capability()
        rows.append(_record(fuse["id"], fuse["observed"], fuse["status"] == "ready", fuse["action"]))
        python = next(row for row in rows if row["id"] == "tool.python")
        cache = getattr(host, "roots", {}).get("cache_root")
        if isinstance(cache, str) and cache.startswith("~/"):
            cache = Path(env["HOME"]) / cache[2:]
        runtime = packaging_runtime(python["observed"]["path"], env, cache, deadline) if python["status"] == "ready" else None
        rows.append(_record("build.macos-dmg-runtime", runtime or {"required": DMG_VERSIONS}, bool(runtime),
                            "Provide the declared ds-store and mac-alias packages for the selected Mac Python."))
    return rows


DMG_PACKAGES = runtime_inputs("macos-dmg")["packages"]
DMG_VERSIONS = {name: DMG_PACKAGES[name]["version"] for name in RUNTIMES["macos-dmg"]["packages"]}
DMG_CHECK = """
import importlib.metadata as metadata, json, pathlib, sys, tempfile
site = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(site))
import ds_store, mac_alias
for module in (ds_store, mac_alias):
    if not pathlib.Path(module.__file__).resolve().is_relative_to(site):
        raise ValueError("DMG module outside selected site")
with tempfile.TemporaryDirectory() as root:
    target = pathlib.Path(root) / "sample"
    target.touch()
    mac_alias.Alias.for_file(str(target))
    with ds_store.DSStore.open(str(target.parent / ".DS_Store"), "w+") as store:
        store["."]["vstl"] = ("type", b"icnv")
        if len(store) != 1:
            raise ValueError("DMG metadata probe failed")
print(json.dumps({name: metadata.version(name) for name in ("ds-store", "mac-alias")}))
"""


def inventory(site):
    """Recheck this inventory in the DMG pipeline just before packaging."""
    directory = Path(site)
    if not directory.is_absolute() or directory.is_symlink():
        raise ValueError("invalid DMG site")
    files = {}
    for name in ("ds_store", "mac_alias"):
        root = directory / name
        if root.is_symlink() or not (root / "__init__.py").is_file():
            raise ValueError("missing or linked DMG library " + name)
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise ValueError("linked or special DMG library file")
            if path.is_file():
                files[str(path.relative_to(directory))] = sha256_file(path)
    return files


def packaging_runtime(python, environment, cache, deadline=None):
    """Inspect the selected interpreter's sites and any existing private DMG SDK."""
    search = _probe(python, ["-I", "-B", "-c", "import json,sys;print(json.dumps(sys.path))"], environment, deadline)
    if search.get("exit") != 0:
        return None
    try:
        paths = json.loads(search["version"])
    except ValueError:
        return None
    if not isinstance(paths, list) or not all(isinstance(path, str) for path in paths):
        return None
    sites = [Path(path) for path in paths if Path(path).is_absolute()]
    if cache:
        sites.extend(sorted((Path(cache) / "macos-dmg-runtime").glob("*/site-packages")))
    for site in dict.fromkeys(sites):
        try:
            files = inventory(site)
            probe = _probe(python, ["-I", "-B", "-c", DMG_CHECK, str(site)], environment, deadline)
            if probe.get("exit") != 0 or json.loads(probe["version"]) != DMG_VERSIONS:
                continue
            context = {"python": {"sha256": sha256_file(python)}, "inputs": runtime_inputs("macos-dmg")}
            return {"python": str(python), "site": str(site), "files": files,
                    "versions": dict(DMG_VERSIONS), "context": context}
        except TimeoutError:
            raise
        except (OSError, ValueError):
            continue
    return None
