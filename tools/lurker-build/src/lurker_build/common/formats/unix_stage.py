"""Inspect a native Unix staging archive without importing candidate code."""

import hashlib
import argparse
from pathlib import Path, PurePosixPath
import re
import tarfile
from collections import deque

from lurker_build.common.dependencies import inputs
from lurker_build.common.recipes.release_profile import BACKENDS, BSD_FILESYSTEM_TOOLS, TCPLAY_LIBRARY
from lurker_build.common.recipes.filesystem_delivery import FREEBSD_BINARY, HELPERS, LINUX_BINARY, LINUX_CONTRACT
from lurker_build.common.records import atomic_json, sha256_file
from lurker_build.common.records import load_json
from lurker_build.common.validation import digest, evidence_path, fields, sequence, text


MANIFEST = "share/lurker/manifest.json"
PRODUCTS = ("lurker", "lurker-helper", "lurker-desktop")
HOST_FUSE = re.compile(r"lib(?:fuse(?:3|-t)?|osxfuse|refuse|perfuse|puffs)(?:\.so(?:\.[0-9]+)*|(?:\.[0-9]+)*\.dylib|\.a)")


NETBSD_PRIVATE = "libexec/lurker/netbsd/"
NETBSD_LIBS = {"librefuse.so.2", "libpuffs.so.2", "libperfuse.so.0"}
NETBSD_PROVIDERS = "share/lurker/provenance/netbsd-fuse.json"
NETBSD_NOTICE = "share/lurker/licenses/NetBSD-FUSE"


def check_sources(files, role, sources):
    root = f"share/lurker/sources/{role}/"
    expected = {root + evidence_path(name): {"sha256": digest(sha), "executable": False}
                for name, sha in sources.items()}
    if not expected or expected != {name: meta for name, meta in files.items() if name.startswith(root)}:
        raise ValueError("packaged sources differ from their build record: " + role)


def check_filesystem_helper(manifest, metadata):
    files = manifest["files"]
    if manifest["os"] == "Linux" and {"veracrypt-userspace", "luks-userspace"}.intersection(manifest["bundled_artifacts"]):
        role, binary = "linux-filesystem", LINUX_BINARY
        proof = metadata("share/lurker/provenance/linux-filesystem.json")
        if (manifest.get("userspace_filesystem") != LINUX_CONTRACT or proof["role"] != role
                or proof["protocol"] != LINUX_CONTRACT["protocol"]):
            raise ValueError("Linux filesystem helper protocol differs")
        outputs = proof["files"]
        checksum = outputs["lurker-fs"]["sha256"]
        licenses = {name[9:]: info["sha256"] for name, info in outputs.items() if name.startswith("licenses/")}
        sources = proof["sources"] | {"verified-source-inputs.json": outputs["verified-source-inputs.json"]["sha256"]}
        if sources.get("build-config") != outputs["build-config"]["sha256"] or "Linux.txt" not in licenses:
            raise ValueError("missing Linux filesystem configuration or notices")
    elif manifest["os"] == "FreeBSD" and set(manifest["selected_backends"]) & {"geli", "veracrypt"}:
        role, binary = "freebsd-guardian", FREEBSD_BINARY
        proof = metadata("share/lurker/provenance/freebsd-guardian.json")
        if proof["guardian_protocol"] != "freebsd-lkl-guardian-5":
            raise ValueError("FreeBSD filesystem guardian protocol differs")
        checksum, sources = proof["binary_sha256"], proof["sources"]
        licenses = {"COPYING": proof["copying_sha256"]}
    else:
        return None
    check_sources(files, role, sources)
    for name, sha in licenses.items():
        path = f"share/lurker/licenses/{role}/" + evidence_path(name)
        if files.get(path) != {"sha256": digest(sha), "executable": False}:
            raise ValueError("filesystem license differs from its build record: " + name)
    if files.get(binary) != {"sha256": digest(checksum), "executable": True}:
        raise ValueError("filesystem helper differs from its build record")
    return binary


def check_linux_luks(manifest, metadata, source_root=None):
    binary = "libexec/lurker/backends/lurker-luks"
    proof = "share/lurker/provenance/luks-userspace.json"
    files = manifest["files"]
    if "luks-userspace" not in manifest["bundled_artifacts"] or binary not in files or proof not in files:
        raise ValueError("missing private Linux LUKS worker or provenance")
    pin = inputs("linux-luks", source_root)
    record = metadata(proof)
    if (any(record.get(key) != value for key, value in pin.items())
            or files[binary] != {"sha256": digest(record["binary_sha256"]), "executable": True}):
        raise ValueError("Linux LUKS worker differs from the pinned build")
    check_sources(files, "linux-luks", record["inputs"] | {
        "cryptsetup.patch": pin["patch_sha256"], "cryptsetup-release.gpg": pin["signing_key_sha256"],
        Path(pin["source"]).name: pin["source_archive_sha256"], Path(pin["signature"]).name: pin["signature_sha256"],
    })
    for name, checksum in pin["license_files"].items():
        path = "share/lurker/licenses/luks-userspace/" + name.removeprefix("licenses/")
        if files.get(path) != {"sha256": checksum, "executable": False}:
            raise ValueError("Linux LUKS notice differs from the pinned build")
    native = [item for item in manifest["native_dependencies"] if item["file"] == binary]
    if (len(native) != 1 or not native[0]["bundled"]
            or any(dep["bundled"] or dep["name"].startswith("libcryptsetup") for dep in native[0]["dependencies"])
            or sorted(dep["name"] for dep in native[0]["dependencies"] if not dep["name"].startswith("/")) != record["needed"]):
        raise ValueError("Linux LUKS worker library inventory differs")
    return binary


def check_netbsd_providers(manifest, record):
    files = manifest["files"]
    if (record.get("kind") != "netbsd-private-fuse" or record.get("os") != "NetBSD"
            or record.get("architecture") != manifest["architecture"] or set(record["libraries"]) != NETBSD_LIBS
            or NETBSD_NOTICE not in files or files[NETBSD_NOTICE].get("executable") is not False
            or record.get("features") != {"puffs_access_abi_version": 1, "perfuse_access_cache_version": 1,
                                          "refuse_access_policy_version": 2, "refuse_cryfs_sync_version": 1}):
        raise ValueError("invalid private NetBSD FUSE provider metadata")
    check_sources(files, "netbsd-fuse", record["original_sources"] | record["patched_sources"] | {
        "fuse-access.patch": record["patch_sha256"], "perfuse-private.patch": record["relay_patch_sha256"],
        "cryfs-sync.patch": record.get("cryfs_patch_sha256")})
    expected = record["libraries"] | {"perfused": record["perfused_sha256"]}
    for name, sha in expected.items():
        if files.get(NETBSD_PRIVATE + name) != {"sha256": digest(sha), "executable": name == "perfused"}:
            raise ValueError("NetBSD provider differs from its private build: " + name)


def link_target(name, target):
    if not isinstance(target, str) or not target or target.startswith("/") or "\\" in target or ":" in target or "\x00" in target:
        raise ValueError("unsafe staged link target")
    parts = list(PurePosixPath(name).parent.parts)
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise ValueError("staged link leaves the payload root")
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts)


def resolve_link(name, members):
    current, seen = name, set()
    while current not in seen:
        seen.add(current)
        parts = PurePosixPath(current).parts
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            member = members.get(prefix)
            if member is not None and member.issym():
                target = link_target(prefix, member.linkname)
                current = "/".join([target, *parts[index:]])
                break
        else:
            if current not in members:
                raise ValueError("staged link has no payload target")
            return current
    raise ValueError("staged link cycle")


def resolve_bundled_dependency(path, members, directories):
    """Resolve loader-relative components and links without leaving the payload."""
    def parts(value):
        if (not isinstance(value, str) or not value or value.startswith("/")
                or "\\" in value or ":" in value or "\x00" in value):
            raise ValueError("unsafe bundled dependency path")
        return value.split("/")

    pending, resolved, links = deque(parts(path)), [], 0
    while pending:
        part = pending.popleft()
        if not part:
            raise ValueError("empty bundled dependency path component")
        if part == ".":
            continue
        if part == "..":
            if not resolved:
                raise ValueError("bundled dependency leaves the payload root")
            resolved.pop()
            continue
        name = "/".join([*resolved, part])
        member = members.get(name)
        if member is not None and member.issym():
            links += 1
            if links > 40:
                raise ValueError("bundled dependency link cycle or excessive link depth")
            pending.extendleft(reversed(parts(member.linkname)))
        elif (member is not None and member.isdir()) or (member is None and name in directories):
            resolved.append(part)
        elif member is not None and member.isfile():
            if pending:
                raise ValueError("bundled dependency traverses a regular file")
            return name
        else:
            raise ValueError("bundled dependency has no payload target")
    raise ValueError("bundled dependency does not name a regular file")


def inspect_archive(archive, expected_sha256, commit, system, architecture, source_root=None):
    if sha256_file(archive) != digest(expected_sha256):
        raise ValueError("staged archive digest differs from its build receipt")
    digest(commit, git=True)
    with tarfile.open(archive, "r:gz") as source:
        members, size = {}, 0
        for member in source:
            parts = PurePosixPath(evidence_path(member.name)).parts
            if parts[0] != "lurker" or len(parts) < 2:
                raise ValueError("staged archive lacks its sole lurker payload root")
            name = "/".join(parts[1:])
            if name in members or not (member.isdir() or member.isfile() or member.issym()):
                raise ValueError("duplicate or special staged archive member")
            if member.uid != 0 or member.gid != 0 or member.mode & 0o7000:
                raise ValueError("staged payload has unsafe ownership or special mode bits")
            if member.isdir() and member.mode & 0o777 != 0o755:
                raise ValueError("staged payload directory is not public mode 0755")
            size += member.size
            if size > 8 * 1024**3 or len(members) >= 250000:
                raise ValueError("staged payload exceeds its size limit")
            members[name] = member
        for name in members:
            if any(str(parent) in members and not members[str(parent)].isdir() for parent in PurePosixPath(name).parents):
                raise ValueError("staged member has a nondirectory ancestor")
        for name, member in members.items():
            if member.issym():
                resolve_link(name, members)

        def metadata(name):
            member = members[name]
            if not member.isfile() or member.size > 16 * 1024**2:
                raise ValueError("staged metadata must be a bounded regular file")
            return load_json(source.extractfile(member).read())

        manifest = metadata(MANIFEST)
        arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(architecture, architecture)
        actual_arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(manifest.get("architecture"), manifest.get("architecture"))
        if type(manifest.get("schema")) is not int or manifest["schema"] != 1 or manifest.get("source_commit") != commit or manifest.get("os") != system or actual_arch != arch:
            raise ValueError("staged source or native platform differs from the planned build")
        inventory = manifest["files"]
        if not isinstance(inventory, dict) or set(inventory) != {name for name, member in members.items() if not member.isdir() and name != MANIFEST}:
            raise ValueError("staged manifest does not cover the complete payload")
        if system == "NetBSD" and (manifest["selected_backends"] or NETBSD_PROVIDERS in inventory):
            check_netbsd_providers(manifest, metadata(NETBSD_PROVIDERS))
        helper = check_filesystem_helper(manifest, metadata)
        for name, expected in inventory.items():
            member = members[name]
            if member.issym():
                fields(expected, "symlink")
                if expected["symlink"] != member.linkname:
                    raise ValueError("staged link differs from its inventory")
            else:
                fields(expected, "sha256 executable")
                if type(expected["executable"]) is not bool or (member.mode & 0o777) != (0o755 if expected["executable"] else 0o644):
                    raise ValueError("staged file mode differs from its inventory")
                actual = hashlib.file_digest(source.extractfile(member), "sha256").hexdigest()
                if actual != digest(expected["sha256"]):
                    raise ValueError("staged file bytes differ from their inventory")
            if system == "NetBSD" and NETBSD_PROVIDERS in inventory and name in {NETBSD_PRIVATE + lib for lib in NETBSD_LIBS}:
                continue
            if helper == name:
                continue
            base = PurePosixPath(name).name
            if name.startswith(HELPERS) or HOST_FUSE.fullmatch(base) or base in {"lurker-fs", "lklfuse", "lklfuse-host-guardian"}:
                raise ValueError("application payload bundles an external filesystem prerequisite")
        for product in PRODUCTS:
            name = "bin/" + product
            member = members[name]
            if not member.isfile() or not inventory[name]["executable"]:
                raise ValueError("staged product is not a regular executable")
            header = source.extractfile(member).read(20)
            machine = int.from_bytes(header[18:20], "little" if header[5:6] == b"\x01" else "big")
            if header[:5] != b"\x7fELF\x02" or machine != {"x86_64": 62, "aarch64": 183}.get(arch):
                raise ValueError("staged product has the wrong native executable format")
        required_private = []
        backend_evidence = {}
        selected = manifest["selected_backends"]
        sequence(selected, text, unique=True)
        if {"geli", "veracrypt", "cgd", "softraid"}.intersection(selected):
            for path in BSD_FILESYSTEM_TOOLS.get(system, ()):
                if manifest["host_tools"].get(Path(path).name) != path:
                    raise ValueError("missing native filesystem tool: " + path)
        for backend in ("gocryptfs", "cryfs"):
            if backend in selected:
                executable = "libexec/lurker/backends/" + backend
                required_private.append(executable)
                provenance = metadata("share/lurker/provenance/" + backend + ".json")
                if (system in ("FreeBSD", "NetBSD") and backend == "cryfs"
                        and (not isinstance(provenance, dict) or "qualification_only" in provenance)):
                    raise ValueError(system + " CryFS provenance must identify a release build")
                if system == "FreeBSD" and backend == "cryfs":
                    if (provenance.get("backend") != "cryfs" or provenance.get("patches") != {}
                            or provenance.get("sha256") != inventory.get(executable, {}).get("sha256")):
                        raise ValueError("FreeBSD CryFS provenance does not match the unpatched staged executable")
                    backend_evidence[backend] = {"patches": provenance["patches"], "sha256": provenance["sha256"]}
        if "cryptomator" in selected:
            required_private.extend("libexec/lurker/backends/cryptomator/" + name for name in ("lurker-cryptomator", "runtime/bin/java"))
            metadata("libexec/lurker/backends/cryptomator/manifest.json")
        if system == "Linux" and ("luks-userspace" in manifest["bundled_artifacts"] or set(selected) == set(BACKENDS["linux"])):
            required_private.append(check_linux_luks(manifest, metadata, source_root))
        if "veracrypt" in selected:
            engines = {"Linux": ("lurker-veracrypt", "lurker-veracrypt-create"), "FreeBSD": ("lurker-veracrypt-bsd",),
                       "OpenBSD": ("lurker-veracrypt-bsd",), "DragonFly": ()}
            if system == "DragonFly":
                if manifest["host_tools"].get("tcplay") != "/sbin/tcplay":
                    raise ValueError("DragonFly VeraCrypt requires system tcplay")
                if manifest["host_libraries"].get("tcplay") != {"path": TCPLAY_LIBRARY, "sha256": sha256_file(TCPLAY_LIBRARY)}:
                    raise ValueError("DragonFly VeraCrypt requires matching system libtcplay")
            required_private.extend("libexec/lurker/backends/" + name for name in engines[system])
        for name in required_private:
            if name not in members or not members[name].isfile() or inventory[name].get("executable") is not True:
                raise ValueError("selected private engine or runtime is missing")
        rust = metadata("share/lurker/provenance/rust-binaries.json")
        notices = metadata("share/lurker/licenses/rust/packages.json")
        if rust.get("source_commit") != commit or rust.get("backend") != "binaries" or notices.get("source_commit") != commit:
            raise ValueError("staged Rust provenance differs from the source build")
        if sorted(notices.get("products", [])) != sorted(PRODUCTS) or not notices.get("packages"):
            raise ValueError("staged Rust notices lack the shipped products or dependencies")
        for product in PRODUCTS:
            if rust["files"][product]["sha256"] != inventory["bin/" + product]["sha256"]:
                raise ValueError("staged product differs from its immediate build provenance")
        notice_files = {name.removeprefix("share/lurker/licenses/rust/"): value for name, value in inventory.items()
                        if name.startswith("share/lurker/licenses/rust/")}
        if rust.get("rust_notices", {}).get("files") != notice_files:
            raise ValueError("staged Rust license inventory differs from build provenance")
        if not manifest.get("desktop_runtime") or not manifest.get("native_dependencies"):
            raise ValueError("staged desktop or native dependency inventory is missing")
        dependency_products = {item.get("file") for item in manifest["native_dependencies"] if item.get("bundled") is True}
        required = {"bin/" + name for name in PRODUCTS}
        if helper:
            required.add(helper)
        if not required.issubset(dependency_products):
            raise ValueError("native dependency inventory omits a shipped product")
        library_roots = [Path(name).resolve() for name in ("/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/pkg/lib")]
        system_loader = {"FreeBSD": "/libexec/ld-elf.so.1", "NetBSD": "/libexec/ld.elf_so",
                         "OpenBSD": "/usr/libexec/ld.so", "DragonFly": "/libexec/ld-elf.so.2"}.get(system)
        directories = {str(parent) for name in members for parent in PurePosixPath(name).parents}
        directories.update(name for name, member in members.items() if member.isdir())
        for item in manifest["native_dependencies"]:
            fields(item, "file bundled dependencies")
            text(item["file"])
            if type(item["bundled"]) is not bool or not isinstance(item["dependencies"], list):
                raise ValueError("invalid native dependency inventory")
            for dependency in item["dependencies"]:
                expected = digest(dependency["sha256"])
                if dependency["bundled"] is True:
                    name = resolve_bundled_dependency(dependency["path"], members, directories)
                    actual = inventory[name].get("sha256")
                elif dependency["bundled"] is False:
                    path = Path(dependency["path"]).resolve(strict=True)
                    native_loader = dependency["path"] == system_loader and str(path) == system_loader
                    if not (native_loader or any(path.is_relative_to(root) for root in library_roots)) or any(
                            item.stat().st_uid != 0 or item.stat().st_mode & 0o022 for item in [path, *path.parents]):
                        raise ValueError("external dependency is not an administrator-controlled native library")
                    actual = sha256_file(path)
                else:
                    raise ValueError("invalid native dependency ownership flag")
                if actual != expected:
                    raise ValueError("native dependency bytes changed after staging")
        return {"schema": 1, "archive_sha256": expected_sha256, "source_commit": commit,
                "manifest_sha256": hashlib.sha256(source.extractfile(members[MANIFEST]).read()).hexdigest(),
                "products": sorted(PRODUCTS), "backends": manifest["selected_backends"], "payload_bytes": size,
                "manifest": manifest, "valid": True} | ({"backend_evidence": backend_evidence} if backend_evidence else {})


def main(argv=None):
    parser = argparse.ArgumentParser()
    for name in ("archive", "sha256", "commit", "system", "architecture", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--source-root", type=Path)
    args = parser.parse_args(argv)
    try:
        result = inspect_archive(Path(args.archive), args.sha256, args.commit, args.system, args.architecture, args.source_root)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, tarfile.TarError) as error:
        result = {"schema": 1, "valid": False, "error": str(error)}
    atomic_json(Path(args.output), result)
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
