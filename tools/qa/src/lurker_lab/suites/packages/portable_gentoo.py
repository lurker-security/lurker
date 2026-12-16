"""Read a supplied Portage repository and prebuilt distfile without extraction."""

import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import tarfile
import zlib

from lurker_lab.suites.bundles import load_json
from lurker_lab.common.formats.elf_libraries import elf_library_names
from lurker_lab.common.formats.gentoo_metadata import REPOSITORY, inspect_metadata
from lurker_lab.common.formats.gentoo_package import DistfileReader, REPOSITORY_DIRECTORIES, member_identity
from lurker_lab.common.formats.linux_payload import validate_files
from lurker_lab.suites.schema import digest, fields, schema, sequence, text
from lurker_lab.common.formats.unix_stage import HOST_FUSE, MANIFEST, PRODUCTS, resolve_bundled_dependency


class _Member(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, source):
        # TarFile otherwise treats a corrupt header after a good member as EOF.
        try:
            return super().fromtarfile(source)
        except tarfile.EOFHeaderError:
            raise
        except tarfile.HeaderError as error:
            raise ValueError(f"Invalid Gentoo tar header: {error}") from error

    def _proc_member(self, source):
        # Bound extension data before tarfile reads it into memory.
        if self.type == tarfile.XHDTYPE:
            if not 0 < self.size <= 65536:
                raise ValueError("Invalid Gentoo extended header size")
        elif self.type not in {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE}:
            raise ValueError("Unsupported Gentoo archive member type")
        return super()._proc_member(source)


def _entries(stream, uid, members, gid=None):
    owner = None
    try:
        with gzip.GzipFile(fileobj=stream, mode="rb") as data, tarfile.open(
            fileobj=data, mode="r|", tarinfo=_Member
        ) as archive:
            for member in archive:
                if owner is None:
                    owner = (uid, member.gid if gid is None else gid)
                name = member_identity(member, members, owner)
                if len(name) > 4096 or len(member.linkname) > 4096 or archive.offset > 9 * 1024**3:
                    raise ValueError("Gentoo archive exceeds path or expansion limits")
                if member.isfile():
                    with archive.extractfile(member) as content:
                        yield name, member, content
                else:
                    yield name, member, None
            # TarFile consumed the first null block. Check the second, any
            # padding and gzip CRC, including the nested distfile stream.
            tail = archive.fileobj.read(1024**2 + 1)
            if not 512 <= len(tail) <= 1024**2 or len(tail) % 512 or any(tail):
                raise ValueError("Invalid Gentoo tar end records or trailing data")
    except (OSError, EOFError, tarfile.TarError, zlib.error, RecursionError) as error:
        raise ValueError(f"Damaged Gentoo archive: {error}") from error


def _repository(stream, identity, read_payload):
    members, controls, payload = {}, {}, None
    for name, member, content in _entries(stream, identity.uid, members):
        if member.isdir() and name in REPOSITORY_DIRECTORIES:
            continue
        if not member.isfile() or member.mode != 0o644:
            raise ValueError(f"Invalid Gentoo repository control or directory {name}")
        match = re.fullmatch(r"distfiles/lurker-install-([0-9.]{1,100})-([0-9a-f]{12})\.tar\.gz", name)
        if match and payload is None:
            version, prefix = match.groups()
            reader = DistfileReader(content)
            payload = read_payload(reader, identity, member.gid)
            if reader.bytes != member.size:
                raise ValueError("Truncated Gentoo distfile")
        elif (name in REPOSITORY or name == "repository/app-crypt/lurker/Manifest"
              or re.fullmatch(r"repository/app-crypt/lurker/lurker-[0-9.]{1,100}\.ebuild", name)):
            if member.size > 1024**2 or len(controls) >= len(REPOSITORY) + 2:
                raise ValueError("Excessive Gentoo repository controls")
            controls[name] = content.read()
        else:
            raise ValueError(f"Unexpected Gentoo repository member {name}")
    if payload is None or not REPOSITORY_DIRECTORIES <= members.keys():
        raise ValueError("Incomplete Gentoo repository or distfile")
    files, commit, floor = payload
    if not commit.startswith(prefix):
        raise ValueError("Gentoo distfile revision differs from the installed manifest")
    checksums = {name: reader.hashes[name].hexdigest() for name in ("blake2b", "sha512")}
    inspect_metadata(controls, version, commit, identity.arch, floor, reader.bytes, checksums)
    return {"version": version, "files": files, "product_commit": commit,
            "native": {"architecture": identity.arch, "distribution": identity.distribution,
                       "source_commit": commit, "glibc_floor": floor}}


_LIBRARY_ROOTS = tuple(Path(path) for path in ("/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib"))


def _library_path(value):
    path = Path(text(value))
    if ".." in path.parts or not any(path.is_relative_to(root) for root in _LIBRARY_ROOTS):
        raise ValueError(f"Unsafe Gentoo runtime library path {value}")
    return path


def _verify_library(path, expected):
    resolved = _library_path(str(path.resolve(strict=True)))
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 512 * 1024**2:
        raise ValueError(f"Invalid Gentoo runtime library {path}")
    for entry in (resolved, *resolved.parents):
        metadata = entry.stat()
        if metadata.st_uid or metadata.st_mode & 0o022:
            raise ValueError(f"Untrusted Gentoo runtime library or ancestor {entry}")
    with resolved.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError(f"Gentoo runtime library differs from the verified dependency {path}")


_LOADER = "/lib64/ld-linux-x86-64.so.2"


def _imports(name, data):
    # elf_library_names has already bounded and validated the AMD64 table
    # before we inspect PT_INTERP in the same immutable bytes.
    libraries = elf_library_names(data)
    if data[7] not in (0, 3) or data[16:18] not in (b"\x02\0", b"\x03\0") or not any(data[56:58]):
        raise ValueError(f"Invalid Linux executable header {name}")
    table = int.from_bytes(data[32:40], "little")
    needed = libraries["needed"]
    for index in range(int.from_bytes(data[56:58], "little")):
        kind, _, offset, _, _, size = struct.unpack_from("<IIQQQQ", data, table + 56 * index)
        if kind == 3:
            if (_LOADER in needed or size != len(_LOADER) + 1
                    or data[offset:offset + size] != _LOADER.encode() + b"\x00"):
                raise ValueError(f"Invalid Gentoo ELF interpreter for {name}")
            needed.append(_LOADER)
    return sorted(needed)


def _dependencies(records, members, files, binaries):
    """Check direct ELF needs independently, then the staged loader closure."""
    versions, declared, external = [], {}, {}
    for item in records:
        fields(item, "file bundled dependencies")
        if item["bundled"] is True:
            name = resolve_bundled_dependency(item["file"], members, set())
            if name in declared:
                raise ValueError(f"Duplicate Gentoo binary dependency record {name}")
            declared[name] = []
        elif item["bundled"] is False:
            _library_path(item["file"])
        else:
            raise ValueError("Invalid Gentoo binary ownership flag")
        for dependency in item["dependencies"]:
            path = dependency["path"]
            expected = digest(dependency["sha256"])
            library = text(dependency["name"])
            if library == _LOADER:
                if dependency["bundled"] is not False or path not in {_LOADER, "/usr" + _LOADER}:
                    raise ValueError("Invalid Gentoo native interpreter path")
            elif "/" in library:
                raise ValueError(f"Unsafe Gentoo dependency name {library}")
            if dependency["bundled"] is True:
                resolved = resolve_bundled_dependency(path, members, set())
                if files[resolved].get("sha256") != expected:
                    raise ValueError(f"Changed Gentoo bundled library {path}")
            elif dependency["bundled"] is False:
                if external.setdefault(_library_path(path), expected) != expected:
                    raise ValueError(f"Conflicting Gentoo runtime library hashes for {path}")
            else:
                raise ValueError("Invalid Gentoo dependency ownership flag")
            required = sequence(dependency["required_versions"], text)
            if item["bundled"]:
                declared[name].append(library)
                for version in required:
                    if re.fullmatch(r"GLIBC_[0-9]+(?:\.[0-9]+)+", version):
                        versions.append(tuple(map(int, version[6:].split("."))))
    if {name: sorted(libs) for name, libs in declared.items()} != binaries:
        raise ValueError("Gentoo manifest differs from ELF runtime dependencies")
    if not versions:
        raise ValueError("Gentoo payload omits its glibc floor")
    for path, expected in external.items():
        _verify_library(path, expected)
    return ".".join(map(str, max(versions)))


# Integration files sit outside the embedded Unix inventory. Pin their
# reviewed bytes so an independent package cannot replace the desktop command.
_ASSETS = {
    "usr/share/applications/io.lurker.desktop.desktop": "5bb1c0149fe51773061c5149b5a4a2aa37131cfcba728f77ffd05585ae317cbf",
    "usr/share/pixmaps/lurker.png": "c1b8caa164354b5472359a30b73c4a05b12d247ebfb2d8d4d0d8d2952f167c64",
}
_PRIVATE = "usr/lib/lurker/"
_ENGINE = "libexec/lurker/backends/"
_CRYPTO = _ENGINE + "cryptomator/"
_PROVENANCE = "share/lurker/provenance/"
_RUST = "share/lurker/licenses/rust/"
_VERACRYPT = _PROVENANCE + "veracrypt-userspace/artifact-manifest.json"
_METADATA = {MANIFEST, _RUST + "packages.json", _PROVENANCE + "rust-binaries.json",
             _PROVENANCE + "cryfs.json", _PROVENANCE + "gocryptfs.json", _CRYPTO + "manifest.json", _VERACRYPT}
_BACKENDS = {"luks", "luks1", "veracrypt", "gocryptfs", "cryfs", "cryptomator"}


def _provenance(metadata, files, binaries, members):
    manifest = metadata[MANIFEST]
    schema(manifest["schema"])
    commit = digest(manifest["source_commit"], git=True)
    if manifest["os"] != "Linux" or manifest["architecture"] != "x86_64":
        raise ValueError("Gentoo manifest requires Linux x86_64")
    if set(sequence(manifest["selected_backends"], text, unique=True)) != _BACKENDS or not manifest["desktop_runtime"]:
        raise ValueError("Gentoo manifest lacks the full Linux backend or desktop profile")
    if manifest["files"] != files or any(type(record.get("executable", False)) is not bool
                                         for record in manifest["files"].values()):
        raise ValueError("Gentoo payload bytes, paths or modes differ from the installed manifest")
    engines = ("cryfs", "gocryptfs", "lurker-veracrypt", "lurker-veracrypt-create", "cryptomator/runtime/bin/java")
    required = {"bin/" + product for product in PRODUCTS} | {_ENGINE + name for name in engines}
    if not required <= binaries.keys() or any(files[name].get("executable") is not True
                                               for name in required | {_CRYPTO + "lurker-cryptomator"}):
        raise ValueError("Gentoo payload lacks a native product, private engine or Java runtime")

    rust = metadata[_PROVENANCE + "rust-binaries.json"]
    notices = metadata[_RUST + "packages.json"]
    if (rust["source_commit"] != commit or rust["backend"] != "binaries" or notices["source_commit"] != commit
            or sorted(notices["products"]) != sorted(PRODUCTS) or not notices["packages"]
            or rust["rust_notices"]["files"] != {k[len(_RUST):]: v for k, v in files.items() if k.startswith(_RUST)}
            or any(rust["files"][name]["sha256"] != files["bin/" + name]["sha256"] for name in PRODUCTS)):
        raise ValueError("Gentoo Rust provenance or notices differ from the shipped products")
    for backend in ("cryfs", "gocryptfs"):
        record = metadata[_PROVENANCE + backend + ".json"]
        if record["backend"] != backend or record["sha256"] != files[_ENGINE + backend]["sha256"]:
            raise ValueError(f"Gentoo {backend} provenance differs from the installed engine")
    vera = metadata[_VERACRYPT]
    if (vera["backend"] != "veracrypt-userspace" or vera["source_commit"] != commit
            or any(vera["files"][name] != files[_ENGINE + name] for name in ("lurker-veracrypt", "lurker-veracrypt-create",
                                                                            "private-libraries.json"))):
        raise ValueError("Gentoo VeraCrypt provenance differs from the installed engine")
    crypto = metadata[_CRYPTO + "manifest.json"]
    hashed = {name[len(_CRYPTO):]: files[resolve_bundled_dependency(name, members, set())]["sha256"]
              for name in files if name.startswith(_CRYPTO) and name != _CRYPTO + "manifest.json"}
    if (crypto["backend"] != "cryptomator" or crypto["architecture"] != "x86_64"
            or crypto["os"] != "Linux" or crypto["files"] != hashed):
        raise ValueError("Gentoo Cryptomator runtime differs from its inventory")
    return commit, _dependencies(manifest["native_dependencies"], members, files, binaries)


def _payload(stream, identity, gid):
    members, files, metadata, binaries = {}, {}, {}, {}
    total = 0
    root = "lurker-install/"
    for name, member, content in _entries(stream, identity.uid, members, gid):
        if member.isdir():
            continue
        if not name.startswith(root):
            raise ValueError("Gentoo distfile leaves the installation root")
        relative = name[len(root):]
        if member.issym():
            files[relative] = {"symlink": member.linkname}
            continue
        total += member.size
        if member.size > 1024**3 or total > 8 * 1024**3:
            raise ValueError("Gentoo payload exceeds byte limits")
        private = relative.removeprefix(_PRIVATE)
        head = content.read(4)
        sha = hashlib.sha256(head)
        if private in _METADATA or head == b"\x7fELF":
            limit = (16 if private in _METADATA else 512) * 1024**2
            if member.size > limit:
                raise ValueError(f"Oversized Gentoo metadata or ELF file {name}")
            data = head + content.read()
            sha.update(data[4:])
            if private in _METADATA:
                if member.mode != 0o644:
                    raise ValueError(f"Executable Gentoo metadata {name}")
                metadata[private] = load_json(data)
            else:
                binaries[private] = _imports(name, data)
        else:
            for block in iter(lambda: content.read(1024**2), b""):
                sha.update(block)
        files[relative] = {"sha256": sha.hexdigest(), "executable": member.mode == 0o755}

    validate_files(files)
    for name, expected in _ASSETS.items():
        if files[name] != {"sha256": expected, "executable": False}:
            raise ValueError(f"Gentoo desktop integration differs at {name}")
    parents = {str(parent) for name in files for parent in PurePosixPath(root + name).parents if str(parent) != "."}
    if parents != {name for name, member in members.items() if member.isdir()}:
        raise ValueError("Gentoo distfile has missing, unrelated or nondirectory ancestors")
    prefix = root + _PRIVATE
    private_members = {name[len(prefix):]: member for name, member in members.items() if name.startswith(prefix)}
    inventory = {name[len(_PRIVATE):]: record for name, record in files.items()
                 if name.startswith(_PRIVATE) and name != _PRIVATE + MANIFEST}
    for name in inventory:
        filename = PurePosixPath(name).name
        if HOST_FUSE.fullmatch(filename) or filename in {"lurker-fs", "lklfuse"}:
            raise ValueError(f"Gentoo package bundles a host filesystem prerequisite {filename}")
        if private_members[name].issym():
            resolve_bundled_dependency(name, private_members, set())
    commit, floor = _provenance(metadata, inventory, binaries, private_members)
    return files, commit, floor


def inspect_package(path, identity, scratch, *, product_commit=None):
    """Return installer inputs from the frozen bundle. No scratch files are needed."""
    if (identity.host_id, identity.system, identity.distribution, identity.arch) != ("gentoo", "Linux", "gentoo", "x86_64"):
        raise ValueError("Portage package requires the assigned Gentoo Linux x86_64 host")
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 8 * 1024**3:
                raise ValueError("Gentoo package must be one bounded regular file")
            result = _repository(stream, identity, _payload)
            after = path.lstat()
            if not os.path.samestat(info, after) or info.st_ctime_ns != after.st_ctime_ns:
                raise ValueError("Gentoo package changed during inspection")
    except (OSError, KeyError, IndexError, TypeError, AttributeError, OverflowError, RecursionError) as error:
        raise ValueError(f"Invalid Gentoo package or missing runtime dependency: {error}") from error
    if product_commit is not None and result["product_commit"] != product_commit:
        raise ValueError("Gentoo product revision differs from the assignment")
    return result
