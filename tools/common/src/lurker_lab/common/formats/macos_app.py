"""Audit an inert app tree against independent pre-package file observations."""

import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import stat

from lurker_lab.common.dependencies import inputs
from lurker_lab.common.formats.mach_o import inspect_macho
from lurker_lab.common.records import read_json
from lurker_lab.common.validation import digest, evidence_path
from lurker_lab.common.formats.unix_stage import HOST_FUSE, link_target


PRODUCTS = ("lurker", "lurker-helper", "lurker-desktop")
GENERATED = {"Contents/Info.plist", "Contents/PkgInfo", "Contents/Resources/Lurker.icns", "Contents/_CodeSignature/CodeResources"}
EXTERNAL = {"/usr/local/lib/libfuse.2.dylib", "/usr/local/lib/libfuse-t.dylib"}
MACHO_MAGIC = {b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}


FILESYSTEM_HELPERS = {
    "lklfuse-macfuse": "/usr/local/lib/libfuse3.4.dylib",
    "fuse-exfat-macfuse": "/usr/local/lib/libfuse.2.dylib",
    "mkfs.xfs": None,
    "mkntfs": None,
    "ntfs2btrfs": None,
}
FILESYSTEM_SOURCES = "Resources/backend-sources/filesystems/"
FILESYSTEM_LICENSES = "Resources/backend-licenses/filesystems/"
FILESYSTEM_MANIFEST = "Resources/filesystems-provenance.json"
FILESYSTEM_NOTICES = (
    "lkl/COPYING", "lkl/LICENSES/preferred/GPL-2.0", "exfat/COPYING",
    "ntfs-3g/COPYING", "ntfs-3g/COPYING.LIB", "ntfs2btrfs/LICENCE",
    "xfsprogs/xfsprogs-GPL-2.0", "xfsprogs/xfsprogs-LGPL-2.1",
    "xfsprogs/inih-LICENSE.txt", "xfsprogs/userspace-rcu-LICENSE.md",
)


def verify_filesystem_stage(source, root, architecture):
    """Check the private stage against this checkout before signing its helpers."""
    inventory = tree_files(root)
    release = inputs("macos-filesystems", source)
    helpers = {"Helpers/" + name for name in FILESYSTEM_HELPERS}
    if not helpers.issubset(inventory) or FILESYSTEM_MANIFEST not in inventory:
        raise ValueError("macOS filesystem helper or provenance is missing")
    for name, record in inventory.items():
        if ("sha256" not in record or not record["bytes"]
                or bool(record["mode"] & 0o111) != (name in helpers)
                or (name not in helpers and name != FILESYSTEM_MANIFEST
                    and not name.startswith((FILESYSTEM_SOURCES, FILESYSTEM_LICENSES)))):
            raise ValueError(f"unexpected macOS filesystem stage entry: {name}")
    manifest = read_json(root / FILESYSTEM_MANIFEST)
    hashes = {name: info["sha256"] for name, info in inventory.items() if name != FILESYSTEM_MANIFEST}
    if manifest != {"schema": 1, "architecture": architecture, "inputs": release, "artifacts": hashes}:
        raise ValueError("macOS filesystem artifacts or source selection changed")
    if any(FILESYSTEM_LICENSES + name not in hashes for name in FILESYSTEM_NOTICES):
        raise ValueError("missing macOS filesystem notices")
    sources = {name + ".tar.gz": release[name]["sha256"] for name in ("exfat", "ntfs-3g", "ntfs2btrfs")}
    sources.update({name: record["sha256"] for name, record in release["xfsprogs"]["sources"].items()})
    sources.update(release["patches"])
    for name, expected in sources.items():
        if hashes.get(FILESYSTEM_SOURCES + name) != expected:
            raise ValueError(f"macOS filesystem source differs from its release input: {name}")
    with gzip.open(root / FILESYSTEM_SOURCES / "lkl.tar.gz", "rb") as archive:
        if hashlib.file_digest(archive, "sha256").hexdigest() != release["lkl"]["tar_sha256"]:
            raise ValueError("unexpected Darwin LKL source archive")
    for name, fuse in FILESYSTEM_HELPERS.items():
        native = inspect_macho(root / "Helpers" / name, architecture)
        external = {item["name"] for item in native["libraries"]
                    if not item["name"].startswith(("/usr/lib/", "/System/Library/"))}
        if native["filetype"] != 2 or native["rpaths"] or external != ({fuse} if fuse else set()):
            raise ValueError(f"unexpected macOS filesystem linkage: {name}")
    return inventory, manifest


def tree_files(root, include_empty=False):
    """Read a bounded tree with descriptor-relative traversal and stable files."""
    root = Path(root)
    result, total = {}, 0
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def visit(descriptor, prefix):
        nonlocal total
        before = os.fstat(descriptor)
        if before.st_mode & 0o7022:
            raise ValueError("app directory has special or writable group/other permissions")
        leaves = sorted(os.listdir(descriptor))
        if include_empty and prefix and not leaves:
            result[prefix.rstrip('/')] = {'directory': True}
        for leaf in leaves:
            name = prefix + leaf
            evidence_path(name)
            info = os.stat(leaf, dir_fd=descriptor, follow_symlinks=False)
            mode = stat.S_IMODE(info.st_mode)
            if stat.S_ISDIR(info.st_mode):
                child = os.open(leaf, flags, dir_fd=descriptor)
                try:
                    opened = os.fstat(child)
                    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                        raise ValueError("app directory changed during observation")
                    visit(child, name + "/")
                finally:
                    os.close(child)
                continue
            if len(result) >= 250000:
                raise ValueError("app tree exceeds its file limit")
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(leaf, dir_fd=descriptor)
                link_target(name, target)
                result[name] = {"symlink": target}
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not mode & 0o7022:
                total += info.st_size
                if total > 8 * 1024**3:
                    raise ValueError("app tree exceeds its byte limit")
                with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=descriptor), "rb") as stream:
                    opened = os.fstat(stream.fileno())
                    if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (
                            info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns):
                        raise ValueError("app file changed before opening")
                    sha = hashlib.file_digest(stream, "sha256").hexdigest()
                    after = os.fstat(stream.fileno())
                    if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (
                            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                        raise ValueError("app file changed during observation")
                result[name] = {"sha256": sha, "bytes": info.st_size, "mode": mode}
            else:
                raise ValueError("app contains hard links, special files or unsafe permissions")
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("app directory changed during observation")

    descriptor = os.open(root, flags)
    try:
        visit(descriptor, "")
    finally:
        os.close(descriptor)
    for name, record in result.items():
        if "symlink" in record:
            resolve_member(name, result)
    return result


def resolve_member(name, inventory):
    seen = set()
    while name not in seen:
        seen.add(name)
        parts = PurePosixPath(name).parts
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            record = inventory.get(prefix, {})
            if "symlink" in record:
                name = "/".join([link_target(prefix, record["symlink"]), *parts[index:]])
                break
        else:
            if name not in inventory:
                raise ValueError("app dependency or link has no payload target")
            return name
    raise ValueError("app tree contains a link cycle")


def normalized(parent, suffix):
    # link_target applies lexical containment before any filesystem lookup.
    return link_target(parent + "/_", suffix)


def linkage_targets(name, binary, native, inventory):
    """Resolve explicit bundle paths; never fall back to host developer libraries."""
    parent = str(PurePosixPath(name).parent)
    # The Java runtime's launcher is the executable context for its dylibs.
    java = "Contents/Resources/backends/cryptomator/runtime/"
    executable = java + "bin" if name.startswith(java) else parent if binary["filetype"] == 2 else "Contents/MacOS"

    def expand(value):
        for token, base in (("@loader_path", parent), ("@executable_path", executable)):
            if value == token or value.startswith(token + "/"):
                return normalized(base, value[len(token):].lstrip("/") or ".")
        raise ValueError("app runtime search path is not relative to bundled code")

    rpaths = [expand(value) for value in binary["rpaths"]]
    # dyld also inherits the Java launcher's run paths for JVM/runtime loads.
    if name.startswith(java) and java + "bin/java" in native and name != java + "bin/java":
        for value in native[java + "bin/java"]["rpaths"]:
            if value == "@loader_path" or value.startswith("@loader_path/"):
                rpaths.append(normalized(java + "bin", value[len("@loader_path"):].lstrip("/") or "."))
            elif value == "@executable_path" or value.startswith("@executable_path/"):
                rpaths.append(normalized(executable, value[len("@executable_path"):].lstrip("/") or "."))
            else:
                raise ValueError("Java launcher has a nonlocal inherited runtime path")
    targets = []
    for library in binary["libraries"]:
        value = library["name"]
        if value.startswith(("/usr/lib/", "/System/Library/")):
            if any(part in {"", ".", ".."} for part in value[1:].split("/")):
                raise ValueError("app system dependency has an ambiguous path")
            target = value
        elif value in EXTERNAL or value == FILESYSTEM_HELPERS["lklfuse-macfuse"]:
            # Only native private backend consumers may use external FUSE.
            if name.startswith("Contents/MacOS/") or name.startswith(java):
                raise ValueError("product or Java code links an external FUSE library")
            helper = name.removeprefix("Contents/Helpers/")
            if ((helper in FILESYSTEM_HELPERS and FILESYSTEM_HELPERS[helper] != value)
                    or (helper not in FILESYSTEM_HELPERS and value not in EXTERNAL)):
                raise ValueError("unexpected external FUSE consumer")
            target = value
        else:
            if value.startswith("@rpath/"):
                candidates = [normalized(base, value[len("@rpath/"):]) for base in rpaths]
            else:
                candidates = [expand(value)]
            resolved = {resolve_member(candidate, inventory) for candidate in candidates if candidate in inventory}
            if len(resolved) != 1:
                raise ValueError("app private dependency is absent or ambiguous")
            target = resolved.pop()
            if target not in native:
                raise ValueError("app private dependency is not audited native code")
        targets.append({key: library[key] for key in ("command", "current_version", "compatibility_version")} | {"target": target})
    return targets


def inspect_app(root, architecture, version, expected):
    """Match every input file; admit only four generated packaging resources."""
    root = Path(root)
    if architecture not in {"arm64", "x86_64"} or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2}", version):
        raise ValueError("app audit requires a fixed native architecture and product version")
    if not isinstance(expected, dict) or not expected or GENERATED.intersection(expected):
        raise ValueError("app input manifest is empty or shadows generated resources")
    inventory = tree_files(root, include_empty=True)
    generated_directories = {name for name, record in inventory.items()
                             if name == 'Contents/Frameworks' and record == {'directory': True} and name not in expected}
    if set(inventory) != set(expected) | GENERATED | generated_directories:
        raise ValueError("app payload differs from its independent input manifest")
    native = {}
    for name, actual in inventory.items():
        if HOST_FUSE.fullmatch(PurePosixPath(name).name) or any(part.endswith(".kext") for part in PurePosixPath(name).parts):
            raise ValueError("app bundles an external filesystem prerequisite")
        if "symlink" not in actual and "directory" not in actual:
            with (root / name).open("rb") as stream:
                magic = stream.read(4)
            if magic in MACHO_MAGIC:
                native[name] = inspect_macho(root / name, architecture)
                modes = {0o444, 0o644, 0o555, 0o755} if name.endswith(".dylib") else {0o755}
            elif name == "Contents/Resources/backends/cryptomator/lurker-cryptomator":
                modes = {0o555, 0o755}
            else:
                modes = {0o444, 0o644}
            # A private checkout and a signed image can agree on an unreadable file.
            if actual["mode"] not in modes:
                raise ValueError(f"unsafe app file permissions: {name}")
    for name, original in expected.items():
        evidence_path(name)
        actual = inventory[name]
        if set(original) == {"directory"} and original['directory'] is True:
            if original != actual:
                raise ValueError("app empty directory changed during packaging")
        elif set(original) == {"symlink"}:
            if original != actual:
                raise ValueError("app link changed during packaging")
        elif set(original) == {"sha256", "bytes", "mode"}:
            digest(original["sha256"])
            if original != actual or name in native:
                raise ValueError("app data differs from its immediate build input")
        elif set(original) == {"native", "mode"}:
            binary = native.get(name)
            if binary is None or original["mode"] != actual.get("mode"):
                raise ValueError(f"app native input is missing or has changed permissions: {name}")
            if any(binary[key] != original["native"][key] for key in ("architecture", "filetype", "cpu_subtype", "flags", "sections", "deployment")):
                raise ValueError("app executable code or data differs from its build input")
        else:
            raise ValueError("app input manifest has unknown record fields")
    if set(native) != {name for name, record in expected.items() if "native" in record}:
        raise ValueError("app contains unexpected executable code")
    for product in PRODUCTS:
        name = "Contents/MacOS/" + product
        if name not in native or native[name]["filetype"] != 2 or inventory[name]["mode"] != 0o755:
            raise ValueError("app lacks a native executable product")
    links = {name: linkage_targets(name, binary, native, inventory) for name, binary in native.items()}
    for name, binary in native.items():
        original = expected[name]["native"]
        def dependency_identity(record, key):
            value = record[key]
            target = value if value.startswith(("/usr/lib/", "/System/Library/")) else PurePosixPath(value).name
            return (record["command"], record["current_version"], record["compatibility_version"], target)
        if sorted(dependency_identity(item, "name") for item in original["libraries"]) != sorted(
                dependency_identity(item, "target") for item in links[name]):
            raise ValueError("app dependency identity changed during packaging")
        identifier = binary["identifier"]
        if identifier is not None and (not identifier["name"].startswith(("@rpath/", "@loader_path/"))
                or PurePosixPath(identifier["name"]).name != PurePosixPath(name).name):
            raise ValueError("app library identity contains a developer path or different basename")
    for name in GENERATED:
        if set(inventory[name]) != {"sha256", "bytes", "mode"} or inventory[name]["mode"] != 0o644 or not 0 < inventory[name]["bytes"] <= 16 * 1024**2:
            raise ValueError("generated app resource is linked, oversized or has unsafe permissions")
    for name in PRODUCTS:
        if any(not item["target"].startswith(("/usr/lib/", "/System/Library/")) for item in links["Contents/MacOS/" + name]):
            raise ValueError("Rust product depends on code outside the native system")
    info_path = root / "Contents/Info.plist"
    if inventory["Contents/Info.plist"].get("bytes", 2**24) > 1024**2:
        raise ValueError("app property list exceeds its bound")
    info_bytes = info_path.read_bytes()
    info = plistlib.loads(info_bytes)
    if not isinstance(info, dict) or info_bytes != plistlib.dumps(info):
        raise ValueError("app property list differs from the canonical generated format")
    fixed = {"CFBundleName": "Lurker", "CFBundleDisplayName": "Lurker", "CFBundleIdentifier": "org.lurker.desktop",
             "CFBundleExecutable": "lurker-desktop", "CFBundleIconFile": "Lurker.icns", "CFBundlePackageType": "APPL",
             "CFBundleShortVersionString": version, "CFBundleVersion": version, "CFBundleInfoDictionaryVersion": "6.0",
             "NSHighResolutionCapable": True, "NSPrincipalClass": "NSApplication",
             "NSHumanReadableCopyright": "Licensed under GPL-3.0-only. See LICENSE.txt."}
    if set(info) != set(fixed) | {"LSMinimumSystemVersion"} or any(info[key] != value for key, value in fixed.items()):
        raise ValueError("app identity differs from the fixed distribution metadata")
    if not isinstance(info["LSMinimumSystemVersion"], str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", info["LSMinimumSystemVersion"]):
        raise ValueError("app minimum system version is invalid")
    minimum = [int(value) for value in info["LSMinimumSystemVersion"].split(".")]
    minimum += [0] * (3 - len(minimum))
    if any(binary["deployment"] is None or binary["deployment"]["minimum"] > minimum for binary in native.values()):
        raise ValueError("app minimum system version is lower than a native payload deployment target")
    if (root / "Contents/PkgInfo").read_bytes() != b"APPL????":
        raise ValueError("app package type differs from APPL")
    icon = root / "Contents/Resources/Lurker.icns"
    size = inventory["Contents/Resources/Lurker.icns"]["bytes"]
    with icon.open("rb") as stream:
        if size > 16 * 1024**2 or stream.read(8) != b"icns" + size.to_bytes(4, "big"):
            raise ValueError("app icon has an invalid native container")
        # A header alone can pass a length check. Require a valid chunk table
        # and the 512pt @2x representation supplied by the release iconset.
        remaining, retina = size - 8, False
        while remaining > 0:
            header = stream.read(8)
            length = int.from_bytes(header[4:], "big")
            if len(header) != 8 or not 8 <= length <= remaining:
                raise ValueError("invalid app icon chunk")
            retina |= header[:4] == b"ic10" and length > 8
            stream.seek(length - 8, 1)
            remaining -= length
        if not retina:
            raise ValueError("app icon lacks its 1024px representation")
    signature = "Contents/_CodeSignature/CodeResources"
    if inventory[signature].get("bytes", 0) <= 0:
        raise ValueError("app code resource seal is absent")
    # Native codesign verification belongs to the caller's journaled operation.
    if tree_files(root, include_empty=True) != inventory:
        raise ValueError("app changed during native and metadata inspection")
    return {"schema": 1, "valid": True, "architecture": architecture, "version": version,
            "files": inventory, "native": native, "dependencies": links, "info": info, "products": list(PRODUCTS)}
