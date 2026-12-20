"""Read the embedded inventory and native inputs of an uninstalled BSD PKG."""

import hashlib
import lzma
from pathlib import PurePosixPath
import stat
import struct
import tarfile

from lurker_lab.suites.bundles import load_json
from lurker_lab.common.formats.elf_libraries import elf_library_names
from lurker_lab.common.formats.pkg_package import PREFIX, validate_files
from lurker_lab.suites.schema import evidence_path
from lurker_lab.common.formats.unix_stage import HOST_FUSE, MANIFEST, resolve_bundled_dependency


BACKENDS = "libexec/lurker/backends/"
PROVENANCE = "share/lurker/provenance/"
LICENSES = "share/lurker/licenses/"
CRYPTO = BACKENDS + "cryptomator/"
METADATA = {
    "+COMPACT_MANIFEST", MANIFEST, CRYPTO + "manifest.json", LICENSES + "rust/packages.json",
    PROVENANCE + "rust-binaries.json", PROVENANCE + "cryfs.json", PROVENANCE + "gocryptfs.json",
    PROVENANCE + "veracrypt-bsd/bsd-veracrypt-source.json", PROVENANCE + "veracrypt-dragonfly.json",
}


class _Txz:
    """Require one complete XZ stream, including its checksum and footer."""

    def __init__(self, source):
        self.source = source
        self.decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=256 * 1024**2)

    def read(self, count):
        while not self.decoder.eof:
            data = b""
            if self.decoder.needs_input:
                data = self.source.read(65536)
                if not data:
                    raise ValueError("truncated PKG XZ stream")
            block = self.decoder.decompress(data, max_length=count)
            if block:
                return block
        if self.decoder.unused_data or self.source.read(1):
            raise ValueError("trailing data after PKG XZ stream")
        return b""


class _Member(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, archive):
        offset = archive.fileobj.tell()
        buf = archive.fileobj.read(512)
        try:
            member = cls.frombuf(buf, archive.encoding, archive.errors)
        except tarfile.EOFHeaderError:
            raise
        except tarfile.HeaderError as error:
            raise ValueError("invalid PKG tar header") from error
        if member.type == tarfile.XHDTYPE:
            if not 0 < member.size <= 16384:
                raise ValueError("unbounded PKG extended header")
        elif member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.SYMTYPE):
            raise ValueError("unsupported PKG entry type")
        member.offset = offset
        return member._proc_member(archive)


def elf_inputs(data):
    """Include PT_INTERP alongside DT_NEEDED for the dependency comparison."""
    names = elf_library_names(data)["needed"]
    if data[16:18] not in (b"\x02\0", b"\x03\0"):
        raise ValueError("PKG ELF is not executable or shared")
    offset = struct.unpack_from("<Q", data, 32)[0]
    count = struct.unpack_from("<H", data, 56)[0]
    # elf_library_names already checked the program header size and bounds.
    loader = None
    for index in range(count):
        kind, start, size = struct.unpack_from("<I4xQ16xQ", data, offset + 56 * index)
        if kind != 3:
            continue
        value = data[start:start + size]
        if (loader or len(value) != size
                or value not in (b"/libexec/ld-elf.so.1\0", b"/libexec/ld-elf.so.2\0")):
            raise ValueError("invalid native PKG ELF interpreter")
        loader = value[:-1].decode()
        names.append(loader)
    return names


def read_payload(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 8 * 1024**3:
        raise ValueError("PKG must be a single bounded regular file")
    metadata, members, needed = {}, {}, {}
    total = 0
    with path.open("rb") as source, tarfile.open(
        fileobj=_Txz(source), mode="r|", tarinfo=_Member, errors="strict", bufsize=65536
    ) as archive:
        for index, member in enumerate(archive):
            if member.size < 0 or member.sparse is not None or set(member.pax_headers) - {"path", "linkpath"}:
                raise ValueError("unsafe PKG member attributes")
            if index < 2:
                name = ("+COMPACT_MANIFEST", "+MANIFEST")[index]
                if member.name != name or not member.isfile() or member.size > 16 * 1024**2:
                    raise ValueError("PKG requires bounded compact and full manifests first")
            else:
                if not member.name.startswith("/" + PREFIX):
                    raise ValueError("PKG payload outside /usr/local")
                name = evidence_path(member.name[len(PREFIX) + 1:])
                if name in members or name.startswith("+") or not name.isprintable() or "%" in name:
                    raise ValueError("duplicate or unsafe PKG payload path")
                leaf = PurePosixPath(name).name
                if HOST_FUSE.fullmatch(leaf) or leaf in {"lurker-fs", "lklfuse"}:
                    raise ValueError("PKG bundles a host filesystem prerequisite")
                members[name] = member
            total += member.size + (len(member.linkname.encode()) if member.issym() else 0)
            if total > 8 * 1024**3 or index >= 250002:
                raise ValueError("PKG exceeds the payload limit")
            if member.issym():
                if member.size or name in METADATA:
                    raise ValueError("unexpected PKG symlink")
                continue
            with archive.extractfile(member) as stream:
                if name in METADATA:
                    if member.size > 16 * 1024**2:
                        raise ValueError("PKG metadata exceeds its size limit")
                    data = stream.read()
                    metadata[name] = load_json(data)
                    if not isinstance(metadata[name], dict):
                        raise ValueError("PKG metadata must be an object: " + name)
                    if name == MANIFEST:
                        metadata["manifest_sha256"] = hashlib.sha256(data).hexdigest()
                else:
                    magic = stream.read(4)
                    if magic == b"\x7fELF":
                        if member.size > 512 * 1024**2:
                            raise ValueError("oversized PKG ELF file")
                        needed[name] = elf_inputs(magic + stream.read())
        # tarfile stops at the first zero block or invalid subsequent header.
        # Require both end blocks and consume the compressed footer explicitly.
        tail = archive.fileobj.read(10241)
        if (archive.fileobj.tell() != archive.offset + 512 + len(tail)
                or not 512 <= len(tail) <= 10240 or len(tail) % 512 or any(tail)):
            raise ValueError("invalid PKG tar end records")

    if MANIFEST not in metadata or "+COMPACT_MANIFEST" not in metadata:
        raise ValueError("PKG lacks the embedded Lurker manifest")
    inventory = metadata[MANIFEST].get("files")
    if not isinstance(inventory, dict) or set(inventory) != members.keys() - {MANIFEST}:
        raise ValueError("embedded PKG inventory does not cover the exact payload")
    files = {PREFIX + name: record for name, record in inventory.items()}
    files[PREFIX + MANIFEST] = {"executable": False, "sha256": metadata["manifest_sha256"]}
    validate_files(files)
    directories = {str(parent) for name in members for parent in PurePosixPath(name).parents}
    for name, member in members.items():
        if member.issym():
            resolve_bundled_dependency(name, members, directories)
    return metadata, files, needed, members, directories
