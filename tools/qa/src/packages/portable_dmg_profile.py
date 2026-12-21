"""Derive the Mac installation inventory from a read-only distribution."""

import hashlib
from pathlib import Path
import re

from lurker_lab.common.records import json_bytes
from .desktop_assets import icon_digests
from lurker_lab.suites.bundles import load_json, regular_bytes
from lurker_lab.common.formats.mach_o import inspect_macho
from lurker_lab.common.formats.macos_app import (
    FILESYSTEM_HELPERS, FILESYSTEM_LICENSES, FILESYSTEM_MANIFEST, FILESYSTEM_NOTICES, FILESYSTEM_SOURCES,
    FUSE_LINKS, GENERATED, PRODUCTS, inspect_app, resolve_member, tree_files,
)
from lurker_lab.common.formats.macos_images import native_plist
from lurker_lab.suites.macos.macos_tree import validate_app_files
from lurker_lab.suites.schema import digest, evidence_path


RESOURCES = "Contents/Resources/"
CRYPTO = RESOURCES + "backends/cryptomator/"
LICENSES = RESOURCES + "backend-licenses/"
HELPERS = "Contents/Helpers/"
MOUNT = {"runtime": "fuse-t", "transport": "fskit", "minimum_os": "26.0"}
FUSE = {"veracrypt": ("macfuse", "/usr/local/lib/libfuse.2.dylib"),
        "cryfs": ("fuse-t", "/usr/local/lib/libfuse-t.dylib")}
MANIFESTS = {"filesystems": "Contents/" + FILESYSTEM_MANIFEST,
             "veracrypt": RESOURCES + "backend-provenance.json", "cryptomator": CRYPTO + "manifest.json",
             **{key: RESOURCES + key + "-provenance.json" for key in ("cryfs", "gocryptfs")}}

# Reviewed recipe pins. Only the license and background are distributed verbatim.
# The icon set and launcher source describe the build inputs.
ASSETS = {
    "LICENSE": "fb981668c18a279e285fc4d83fba1e836cc84dd4daa73c9697d3cfd2d8aca6e0",
    "assets/macos/dmg-background.tiff": "f2c2f1b2e6e891c70508b48f1fefe42e819d7e66aa5a56c82f768929f70e2686",
    **icon_digests(),
    "lurker/native/macos/cryptomator-launcher.c": "8cccf27037a50772416cdb6732f0e1b39cb0f9e40c681d206c7611f77bf42798",
}
NOTICES = "3076a97acea3f0b7861363f01821e94b4cfae7caa4a8d4f09ffa82f21e4a8171"
PRIVATE_FILES = {
    "source/pom.xml", "source/src/main/java/module-info.java",
    "source/src/main/java/org/lurker/cryptomator/Main.java", "lurker-cryptomator",
}


def check_provenance(records):
    for backend, record in records.items():
        if (not isinstance(record, dict) or type(record.get("schema")) is not int or record["schema"] != 1
                or backend not in {"veracrypt", "filesystems"} and record.get("backend") != backend):
            raise ValueError(f"invalid {backend} metadata")
        if backend in FUSE:
            runtime, library = FUSE[backend]
            if (record["external_libraries"] != [library] or record["fuse_runtime"]["library"] != library
                    or record["fuse_runtime"]["implementation"] != runtime):
                raise ValueError(f"unexpected {backend} external FUSE transport")
    vc, go, cry, java = (records[key] for key in ("veracrypt", "gocryptfs", "cryfs", "cryptomator"))
    if vc["architecture"] != "arm64" or "lurker-veracrypt" not in vc["artifacts"]:
        raise ValueError("Unexpected Mac VeraCrypt program or architecture")
    if (go["target"] != {"GOARCH": "arm64", "GOOS": "darwin"} or go["mount"] != MOUNT
            or go["external_libraries"] != [] or "LICENSE" not in go["license_files"]):
        raise ValueError("Unexpected Mac gocryptfs target, transport or notices")
    if (cry["target"] != {"machine": "arm64", "os": "Darwin"} or cry["mount"] != MOUNT
            or "LICENSE.txt" not in cry["license_files"]):
        raise ValueError("Unexpected Mac CryFS target, transport or notices")
    if (java["os"] != "Darwin" or java["architecture"] != "arm64" or java["fenced_mountpoint_protocol"] != 1
            or java["mount"] != dict(MOUNT, provider="org.cryptomator.frontend.fuse.mount.FuseTMountProvider")):
        raise ValueError("unexpected Mac Cryptomator target or transport")


def cryptomator_files(manifest, inventory):
    files = manifest["files"]
    locked = manifest["sources"].get("sha256")
    if not isinstance(locked, dict) or not locked:
        raise ValueError("The Mac module profile is incomplete")
    modules = {"mods/" + name: sha for name, sha in locked.items()}
    required = {"mods/lurker-cryptomator-1.0.0.jar", "licenses/CRYPTOMATOR-NOTICES.md",
                "licenses/LURKER-CRYPTOMATOR-AGPL-3.0.txt", "runtime/bin/java", "runtime/lib/modules",
                "runtime/lib/server/libjvm.dylib", "runtime/lib/libjli.dylib", "runtime/release"}
    if not required.union(PRIVATE_FILES).issubset(files):
        raise ValueError("incomplete Cryptomator module, runtime or notice inventory")
    lock = hashlib.sha256(json_bytes(manifest["sources"])).hexdigest()
    pins = modules | {"source/dependencies.lock.json": lock}
    if any(files.get(name) != sha for name, sha in pins.items()):
        raise ValueError("Cryptomator module, launcher or source differs from the reviewed profile")
    moved = {"source": "backend-sources", "licenses": "backend-licenses", "build-evidence": "backend-build-evidence"}
    paths = {}
    for name, sha in files.items():
        prefix, _, suffix = evidence_path(name).partition("/")
        path = CRYPTO + name
        if prefix in moved and suffix:
            path = RESOURCES + moved[prefix] + "/cryptomator/" + suffix
        elif not (name.startswith("runtime/") or name in modules or name in required or name == "lurker-cryptomator"):
            raise ValueError(f"unexpected Cryptomator member {name}")
        if "symlink" in inventory.get(path, {}):
            target = resolve_member(path, inventory)
            if (not name.startswith("runtime/legal/") or not target.startswith(CRYPTO + "runtime/legal/")
                    or inventory[path]["symlink"] != "../java.base/" + Path(name).name):
                raise ValueError(f"unexpected Cryptomator link {path}")
        paths[path] = digest(sha)
    return paths


def app_inputs(root, files, provenance):
    """Bind data to manifests and code to post-signing sections and native linkage."""
    data = {path: files[path]["sha256"] for path in MANIFESTS.values()}
    data[RESOURCES + "LICENSE.txt"] = ASSETS["LICENSE"]
    notices = {name: record.get("sha256") for name, record in files.items()
               if name.startswith((LICENSES + "wxWidgets", LICENSES + "VeraCrypt"))}
    if hashlib.sha256(json_bytes(notices)).hexdigest() != NOTICES:
        raise ValueError("VeraCrypt and wxWidgets notices differ from the reviewed profile")
    data.update(notices)
    code = {"Contents/MacOS/" + name for name in PRODUCTS} | {HELPERS + "lurker-cryptomator"}
    filesystem = provenance["filesystems"]
    artifacts = filesystem["artifacts"]
    helpers = {"Helpers/" + name for name in FILESYSTEM_HELPERS}
    notices = {FILESYSTEM_LICENSES + name for name in FILESYSTEM_NOTICES}
    if (filesystem.get("architecture") != "arm64" or not isinstance(artifacts, dict)
            or not helpers.union(notices).issubset(artifacts)):
        raise ValueError("The Mac filesystem records are incomplete")
    for name, sha in artifacts.items():
        path = "Contents/" + evidence_path(name)
        digest(sha)
        if name in helpers:
            code.add(path)
        elif name.startswith((FILESYSTEM_SOURCES, FILESYSTEM_LICENSES)):
            data[path] = sha
        else:
            raise ValueError("Unexpected Mac filesystem helper or data")
    for backend in ("veracrypt", "gocryptfs", "cryfs"):
        record = provenance[backend]
        if backend == "veracrypt":
            binaries = record["artifacts"]
            engine, prefix = "lurker-veracrypt", "Frameworks/"
        else:
            binaries = {backend: record["sha256"], **record.get("private_libraries", {})}
            if backend in record.get("private_libraries", {}):
                raise ValueError(f"duplicate {backend} engine declaration")
            engine, prefix = backend, backend + "-libs/"
            for name, sha in record["license_files"].items():
                data[LICENSES + backend + "/" + evidence_path(name)] = digest(sha)
        for name, sha in binaries.items():
            digest(sha)  # Signed binaries no longer have their pre-signing byte hashes.
            if name == engine:
                code.add(HELPERS + name)
            else:
                if not name.startswith(prefix) or not re.fullmatch(r"[^/]+\.dylib", name[len(prefix):]):
                    raise ValueError(f"invalid {backend} library {name}")
                path = "Contents/Frameworks/" + name[len(prefix):]
                if path in code:
                    raise ValueError(f"duplicate private library {path}")
                code.add(path)
    for path, sha in cryptomator_files(provenance["cryptomator"], files).items():
        relative = path.removeprefix(CRYPTO)
        if relative in ("runtime/bin/java", "runtime/bin/keytool", "runtime/lib/jspawnhelper") or (
                relative.startswith("runtime/lib/") and relative.endswith(".dylib")):
            code.add(path)
        else:
            data[path] = sha
    # The Java runtime can contain empty directories. File digests never list them.
    expected = {name: record for name, record in files.items()
                if record == {"directory": True} and name.startswith(CRYPTO + "runtime/")}
    for name, sha in data.items():
        target = files[resolve_member(name, files)]
        mode = 0o755 if name == CRYPTO + "lurker-cryptomator" else 0o644
        if (target.get("sha256") != sha or not target.get("bytes") or target.get("mode") not in {mode, mode & ~0o200}
                or "symlink" in files[name] and not name.startswith(CRYPTO + "runtime/legal/")):
            raise ValueError(f"Mac distribution data, link or permissions differ for {name}")
        expected[name] = files[name]
    for name in sorted(code):
        record = files.get(name, {})
        library = name.endswith(".dylib")
        if record.get("mode") not in ({0o644, 0o755, 0o444, 0o555} if library else {0o755}):
            raise ValueError(f"missing or unsafe Mac executable {name}")
        binary = inspect_macho(root / name, "arm64")
        if binary["filetype"] != (6 if library else 2):
            raise ValueError(f"wrong native code type for {name}")
        expected[name] = {"native": binary, "mode": record["mode"]}
    return expected


def audit_app(root: Path, product_commit):
    files = validate_app_files(tree_files(root, include_empty=True))

    def read(name, limit):
        if not 0 < files.get(name, {}).get("bytes", 0) <= limit:
            raise ValueError(f"missing, linked or oversized Mac metadata {name}")
        return regular_bytes(root, name)

    info = native_plist(read("Contents/Info.plist", 1024**2))
    version = info.get("CFBundleShortVersionString")
    if not isinstance(version, str):
        raise ValueError("missing Mac app version")
    provenance = {name: load_json(read(path, 16 * 1024**2)) for name, path in MANIFESTS.items()}
    check_provenance(provenance)
    expected = app_inputs(root, files, provenance)
    extra = sorted(set(files) - set(expected) - GENERATED - {"Contents/Frameworks"})
    if extra:
        raise ValueError("Unexpected app payload entries " + ", ".join(extra[:3])[:240])
    audited = inspect_app(root, "arm64", version, expected)
    if audited["files"] != files:
        raise ValueError("Mac app changed during admission")
    dependencies = audited["dependencies"]
    pending = [name for name in dependencies if name.startswith(HELPERS)]
    reached = set()
    while pending:
        name = pending.pop()
        if name not in reached:
            reached.add(name)
            pending.extend(item["target"] for item in dependencies[name] if item["target"].startswith("Contents/Frameworks/"))
    extra = sorted(name for name in dependencies if name.startswith("Contents/Frameworks/") and name not in reached)
    if extra:
        raise ValueError(f"unreferenced Mac private library {extra[0]}")
    for name, libraries in dependencies.items():
        external = [item["target"] for item in libraries if item["target"].startswith("/usr/local/")]
        required = [FUSE_LINKS[name]] if name in FUSE_LINKS else []
        if external != required:
            raise ValueError(f"unexpected Mac FUSE dependency for {name}")
    inputs = {"schema": 1, "source_commit": product_commit, "architecture": "arm64", "files": expected,
              "provenance": provenance, "backends": ["apfs", "apple", "cryfs", "cryptomator", "gocryptfs", "veracrypt"],
              "assets": ASSETS.copy()}
    return audited, inputs
