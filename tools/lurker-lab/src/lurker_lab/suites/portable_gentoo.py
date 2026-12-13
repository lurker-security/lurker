"""Read a supplied Portage repository and prebuilt distfile without extraction."""

import gzip
import hashlib
from pathlib import Path
import re
import stat
import tarfile
import zlib

from .gentoo_metadata import REPOSITORY, inspect_metadata
from .gentoo_package import DistfileReader, REPOSITORY_DIRECTORIES, member_identity
from .schema import digest, fields, sequence, text
from .unix_stage import resolve_bundled_dependency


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
            if library != "/lib64/ld-linux-x86-64.so.2" and "/" in library:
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
                if not library.startswith("/"):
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
