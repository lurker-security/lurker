"""Inspect the loader and GNU version records without executing a DEB payload."""

from pathlib import Path
import struct

from lurker_lab.common.formats.elf_libraries import dynamic_strings, elf_library_names


LOADER = "/lib64/ld-linux-x86-64.so.2"
SYSTEM_LIB = Path("/usr/lib/x86_64-linux-gnu")


def elf_info(data):
    """Use the shared AMD64 reader to validate the segments and DT_NEEDED names."""
    info = elf_library_names(data)
    if info is None or data[16:18] not in (b"\x02\0", b"\x03\0"):
        raise ValueError("expected a native AMD64 executable or library")
    base = struct.unpack_from("<Q", data, 32)[0]
    needed = {name: set() for name in info["needed"]}
    loads, tags = [], {}
    for index in range(struct.unpack_from("<H", data, 56)[0]):
        kind, _, start, address, _, length = struct.unpack_from("<IIQQQQ", data, base + 56 * index)
        if kind == 1:
            loads.append((start, address, length))
        elif kind == 2:
            for tag, value in struct.iter_unpack("<QQ", data[start:start+length]):
                if tag == 0:
                    break
                if tag in {5, 10, 15, 29, 0x6ffffffc, 0x6ffffffd, 0x6ffffffe, 0x6fffffff}:
                    if tag in tags:
                        raise ValueError("duplicate ELF dependency metadata")
                    tags[tag] = value
        elif kind == 3:
            if LOADER in needed or data[start:start+length] != LOADER.encode() + b"\0":
                raise ValueError("unexpected ELF interpreter")
            needed[LOADER] = set()
    if not loads:
        raise ValueError("ELF has no loadable segment")
    if not tags:
        return info["soname"], needed, set()
    if 5 not in tags or not 0 < tags.get(10, 0) <= 16 * 1024**2:
        raise ValueError("missing or excessive ELF strings")
    strings = dynamic_strings(data, loads, tags[5], tags[10])

    def string(offset):
        end = strings.find(b"\0", offset, offset + 1024)
        if end <= offset:
            raise ValueError("invalid ELF version or path string")
        return strings[offset:end].decode("ascii")

    for tag in (15, 29):
        if tag in tags and not set(string(tags[tag]).split(":")) <= {"$ORIGIN", "$ORIGIN/../lib", "$ORIGIN/lib"}:
            raise ValueError("unapproved ELF library search path")

    def records(tag, fmt):
        if tag not in tags and tag + 1 not in tags:
            return
        if tag not in tags or not 0 < tags.get(tag + 1, 0) <= 1024:
            raise ValueError("missing or excessive ELF version table")
        position = tags[tag]
        for index in range(tags[tag + 1]):
            row = struct.unpack(fmt, dynamic_strings(data, loads, position, struct.calcsize(fmt)))
            if row[0] != 1 or bool(row[-1]) != (index + 1 < tags[tag + 1]):
                raise ValueError("invalid ELF version chain")
            yield position, row
            position += row[-1]

    # DT_VERNEED and DT_VERDEF use virtual addresses and relative linked lists.
    budget = 65536
    for position, (_, count, library, offset, _) in records(0x6ffffffe, "<HHIII"):
        name = string(library)
        budget -= count
        if name not in needed or not count or budget < 0:
            raise ValueError("unexpected ELF version requirement")
        position += offset
        for index in range(count):
            _, _, _, version, advance = struct.unpack("<IHHII", dynamic_strings(data, loads, position, 16))
            if bool(advance) != (index + 1 < count):
                raise ValueError("invalid ELF version requirement chain")
            needed[name].add(string(version))
            position += advance
    provided = set()
    for position, row in records(0x6ffffffc, "<HHHHIII"):
        offset = struct.unpack("<I", dynamic_strings(data, loads, position + row[-2], 4))[0]
        provided.add(string(offset))
    return info["soname"], needed, provided


def check_libraries(required):
    """Check current trusted SONAMEs and ABI versions, allowing distro updates."""
    for name, versions in sorted(required.items()):
        if name != LOADER and (Path(name).name != name or name in {"", ".", ".."}):
            raise ValueError("invalid DEB runtime library name")
        path = Path(LOADER) if name == LOADER else SYSTEM_LIB / name
        resolved = path.resolve(strict=True)
        if (not resolved.is_relative_to(SYSTEM_LIB) or not resolved.is_file()
                or resolved.stat().st_size > 512 * 1024**2
                or any(p.stat().st_uid != 0 or p.stat().st_mode & 0o022 for p in (resolved, *resolved.parents))):
            raise ValueError("untrusted DEB runtime library: " + name)
        soname, _, available = elf_info(resolved.read_bytes())
        if soname != path.name or not versions <= available:
            raise ValueError(f"incompatible DEB runtime library {name}, missing versions {sorted(versions - available)}")
