"""Observe administrator-owned BSD dependency inputs independently of a package."""

from pathlib import Path
import re

from lurker_lab.common.records import sha256_file
from lurker_lab.common.formats.pkg_package import validate_dependencies


PKG = "/usr/local/sbin/pkg"
DISPLAY = ("X11", "X11-xcb", "Xcursor", "Xi", "xcb", "xkbcommon", "xkbcommon-x11")


def administrator_file(value, expected=None):
    original = Path(value)
    if not original.is_absolute():
        raise ValueError("native package dependency path must be absolute")
    path = original.resolve(strict=True)
    if not path.is_file() or any(item.stat().st_uid != 0 or item.stat().st_mode & 0o022 for item in (path, *path.parents)):
        raise ValueError("native package dependency is not administrator-controlled")
    actual = sha256_file(path)
    if expected is not None and actual != expected:
        raise ValueError("native package dependency differs from verified staging")
    return str(path), actual


def dependency_paths(manifest, system):
    if system not in {"FreeBSD", "DragonFly"} or manifest["os"] != system:
        raise ValueError("native PKG dependencies require the staged BSD platform")
    paths = {}
    for binary in manifest["native_dependencies"]:
        for dependency in binary["dependencies"]:
            if dependency["bundled"] is False:
                path, actual = administrator_file(dependency["path"], dependency["sha256"])
                if path.startswith("/usr/local/"):
                    paths[path] = actual
    for value in manifest["host_tools"].values():
        path, actual = administrator_file(value)
        if path.startswith("/usr/local/"):
            paths[path] = actual
    for library in DISPLAY:
        candidates = [path for path in sorted(Path("/usr/local/lib").glob("lib" + library + ".so.*")) if path.is_file()]
        if not candidates:
            raise ValueError("native desktop library is unavailable: " + library)
        path, actual = administrator_file(candidates[0])
        paths[path] = actual
    path, actual = administrator_file("/usr/local/bin/sudo")
    paths[path] = actual
    if system == "FreeBSD" and "cryptomator" in manifest["selected_backends"]:
        fuse = manifest.get("host_fuse", {}).get("cryptomator", {})
        value = fuse.get("path", "")
        if fuse.get("api") != "fuse3" or not re.fullmatch(r"/usr/local/lib/libfuse3\.so\.[0-9.]+", value):
            raise ValueError("native FreeBSD Cryptomator FUSE3 dependency is unavailable")
        path, actual = administrator_file(value, fuse["sha256"])
        paths[path] = actual
    if "pefs" in manifest["selected_backends"]:
        path, actual = administrator_file("/boot/modules/pefs.ko")
        paths[path] = actual
    return paths


def observe_inputs(case, inputs, identity, manifest):
    index = 0

    def query(argv):
        nonlocal index
        index += 1
        result = case.operation("pkg-input-" + str(index), argv, inputs.source, inputs.environment, timeout_seconds=30)
        if result["exit"] != 0 or result["retained"]:
            case.check("native-package-valid", False, argv=argv, exit_value=result["exit"],
                       duration_ms=result["duration_ms"], log=result["published_log"])
        data = Path(result["log"]).read_bytes()
        if len(data) > 1024**2:
            raise ValueError("native PKG input observation exceeds its size limit")
        return data.decode("utf-8", errors="strict").strip()

    abi, altabi = query([PKG, "config", "ABI"]), query([PKG, "config", "ALTABI"])
    release = query(["/sbin/sysctl", "-n", "kern.osreldate"])
    dependencies, owners = {}, {}
    paths = dependency_paths(manifest, identity.system)
    for path in sorted(paths):
        owner = query([PKG, "which", "-q", path])
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_+.,-]*", owner):
            raise ValueError("native PKG file owner is not one package identity")
        fields = query([PKG, "query", "%n\t%v\t%o", owner]).split("\t")
        if len(fields) != 3:
            raise ValueError("native PKG dependency observation is ambiguous")
        name, version, origin = fields
        record = {"version": version, "origin": origin}
        if name in dependencies and dependencies[name] != record:
            raise ValueError("native PKG dependency changed during observation")
        dependencies[name], owners[path] = record, name
    validate_dependencies(dependencies)
    if "pefs" in manifest["selected_backends"]:
        pefs, _ = administrator_file("/usr/local/sbin/pefs")
        module, _ = administrator_file("/boot/modules/pefs.ko")
        if owners.get(pefs) != owners.get(module) or owners.get(module) != "pefs-kmod":
            raise ValueError("native PEFS utility and module require one pefs-kmod package")
        annotations = query([PKG, "query", "%At\t%Av", "pefs-kmod"])
        rows = [line.split("\t") for line in annotations.splitlines()]
        if any(len(row) != 2 for row in rows) or dict(rows).get("FreeBSD_version") != release:
            raise ValueError("native PEFS module package differs from the running kernel cohort")
    result = {"schema": 1, "abi": abi, "altabi": altabi, "osreldate": release, "dependencies": dependencies,
              "paths": {path: {"sha256": paths[path], "owner": owners[path]} for path in sorted(paths)}}
    case.add_evidence("native-pkg-inputs", result)
    return result
