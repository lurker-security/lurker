"""Hash native Mach-O sections independently of symbol stripping and signing."""

import hashlib
import os
from pathlib import Path
import stat
import struct


CPUS = {"arm64": 0x0100000C, "x86_64": 0x01000007}
ZERO_FILL = {1, 12, 18}
# Binary format definitions:
# https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h
# https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/fat.h


def inspect_macho(path, architecture="arm64"):
    if architecture not in CPUS:
        raise ValueError("unknown native Mach-O architecture")
    path = Path(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 32 <= before.st_size <= 1024**3:
            raise ValueError("native Mach-O must be a bounded regular file without links")

        def read(offset, length):
            if offset < 0 or length < 0 or offset + length > before.st_size:
                raise ValueError("native Mach-O record leaves its file")
            stream.seek(offset)
            value = stream.read(length)
            if len(value) != length:
                raise ValueError("native Mach-O record is truncated")
            return value

        start, size = 0, before.st_size
        if read(0, 4) == b"\xca\xfe\xba\xbe":
            count = struct.unpack(">I", read(4, 4))[0]
            if not 1 <= count <= 32:
                raise ValueError("invalid native Mach-O universal architecture count")
            ranges, selected = [], []
            for index in range(count):
                cpu, subtype, offset, length, alignment = struct.unpack(">IIIII", read(8 + 20 * index, 20))
                if (alignment > 31 or offset % (1 << alignment) or offset < 8 + 20 * count
                        or length < 32 or offset + length > before.st_size
                        or any(offset < end and begin < offset + length for begin, end in ranges)):
                    raise ValueError("native Mach-O universal slices overlap or leave the file")
                ranges.append((offset, offset + length))
                if cpu == CPUS[architecture]:
                    selected.append((offset, length))
            if len(selected) != 1:
                raise ValueError("native Mach-O lacks one unambiguous selected architecture")
            start, size = selected[0]
        header = struct.unpack("<IIIIIIII", read(start, 32))
        magic, cpu, subtype, filetype, count, command_bytes, flags, reserved = header
        if (magic != 0xFEEDFACF or cpu != CPUS[architecture] or filetype not in {2, 6, 8}
                or reserved != 0 or not 1 <= count <= 4096 or not 8 <= command_bytes <= 16 * 1024**2
                or 32 + command_bytes > size):
            raise ValueError("native Mach-O header differs from its declared target")
        commands = read(start + 32, command_bytes)
        sections, ranges, cursor = {}, [], 0
        libraries, rpaths, identifier, deployment = [], [], None, None

        def name(value):
            text, separator, padding = value.partition(b"\0")
            if not text or separator and any(padding):
                raise ValueError("native Mach-O section name is ambiguous")
            return text.decode("ascii", errors="strict")

        for _ in range(count):
            if cursor + 8 > len(commands):
                raise ValueError("native Mach-O load commands are truncated")
            command, length = struct.unpack_from("<II", commands, cursor)
            if length < 8 or length % 8 or cursor + length > len(commands):
                raise ValueError("native Mach-O load command has an invalid size")
            if command in {0x24, 0x32}:  # LC_VERSION_MIN_MACOSX / LC_BUILD_VERSION
                if deployment is not None or length < (16 if command == 0x24 else 24):
                    raise ValueError("native Mach-O deployment target is truncated or ambiguous")
                if command == 0x24:
                    if length != 16:
                        raise ValueError("native Mach-O legacy deployment command has invalid bounds")
                    minimum, sdk = struct.unpack_from("<II", commands, cursor + 8)
                else:
                    platform, minimum, sdk, tools = struct.unpack_from("<IIII", commands, cursor + 8)
                    if platform != 1 or tools > 128 or length != 24 + 8 * tools:
                        raise ValueError("native Mach-O build platform or tool table differs from macOS")
                def version(value):
                    return [value >> 16, (value >> 8) & 0xFF, value & 0xFF]
                if minimum >> 16 < 10 or sdk and sdk < minimum:
                    raise ValueError("native Mach-O deployment target is invalid or newer than its SDK")
                deployment = {"platform": "macos", "minimum": version(minimum), "sdk": version(sdk) if sdk else None}
            if command in {0xC, 0xD, 0x80000018, 0x8000001F, 0x20, 0x80000023, 0x8000001C}:
                minimum = 12 if command == 0x8000001C else 24
                if length < minimum:
                    raise ValueError("native Mach-O linkage command is truncated")
                offset = struct.unpack_from("<I", commands, cursor + 8)[0]
                if not minimum <= offset < length:
                    raise ValueError("native Mach-O linkage name overlaps its command fields")
                value, separator, padding = commands[cursor + offset:cursor + length].partition(b"\0")
                if not value or not separator or any(padding) or any(byte < 32 or byte == 127 for byte in value):
                    raise ValueError("native Mach-O linkage name is empty, unbounded or ambiguous")
                value = value.decode("utf-8", errors="strict")
                if command == 0x8000001C:
                    if value in rpaths:
                        raise ValueError("native Mach-O has duplicate runtime search paths")
                    rpaths.append(value)
                else:
                    timestamp, current, compatibility = struct.unpack_from("<III", commands, cursor + 12)
                    record = {"command": command, "name": value, "current_version": current,
                              "compatibility_version": compatibility}
                    if command == 0xD:
                        if identifier is not None:
                            raise ValueError("native Mach-O has multiple library identities")
                        identifier = record
                    else:
                        libraries.append(record)
            if command == 0x19:  # LC_SEGMENT_64
                if length < 72:
                    raise ValueError("native Mach-O segment command is truncated")
                values = struct.unpack_from("<II16sQQQQiiII", commands, cursor)
                segment, file_offset, file_bytes, section_count = name(values[2]), values[5], values[6], values[9]
                protection = {"maximum": values[7], "initial": values[8]}
                if section_count > 4096 or length != 72 + 80 * section_count or file_offset + file_bytes > size:
                    raise ValueError("native Mach-O segment has invalid section or file bounds")
                for index in range(section_count):
                    values = struct.unpack_from("<16s16sQQIIIIIIII", commands, cursor + 72 + 80 * index)
                    section_name, segment_name = name(values[0]), name(values[1])
                    key = segment_name + "/" + section_name
                    section_bytes, offset, section_type = values[3], values[4], values[8] & 0xFF
                    if segment_name != segment or key in sections:
                        raise ValueError("native Mach-O section has a duplicate or different segment identity")
                    result = {"bytes": section_bytes, "type": section_type, "address": values[2], "alignment": values[5],
                              "flags": values[8], "protection": protection, "sha256": None}
                    if section_type not in ZERO_FILL:
                        if (offset > size or section_bytes and (offset < 32 + command_bytes or offset + section_bytes > size
                                or offset < file_offset or offset + section_bytes > file_offset + file_bytes
                                or any(offset < end and begin < offset + section_bytes for begin, end in ranges))):
                            raise ValueError("native Mach-O section overlaps metadata or leaves its segment")
                        ranges.append((offset, offset + section_bytes))
                        digest, remaining = hashlib.sha256(), section_bytes
                        stream.seek(start + offset)
                        while remaining:
                            chunk = stream.read(min(1024 * 1024, remaining))
                            if not chunk:
                                raise ValueError("native Mach-O section is truncated")
                            digest.update(chunk)
                            remaining -= len(chunk)
                        result["sha256"] = digest.hexdigest()
                    sections[key] = result
            cursor += length
        if cursor != len(commands):
            raise ValueError("native Mach-O has unused load command bytes")
        text_section = sections.get("__TEXT/__text", {})
        if text_section.get("bytes", 0) <= 0:
            # OpenJDK's system-symbol lookup library provides a loader handle.
            # The macOS runtime has one empty, file-backed __text section here.
            lookup_path = ("backends", "cryptomator", "runtime", "lib", "libsyslookup.dylib")
            empty_lookup = (filetype == 6 and path.parts[-len(lookup_path):] == lookup_path
                            and identifier is not None and identifier["name"] == "@rpath/libsyslookup.dylib"
                            and [(item["command"], item["name"]) for item in libraries] == [(0xC, "/usr/lib/libSystem.B.dylib")]
                            and rpaths == ["@loader_path", "@loader_path/server"]
                            and set(sections) == {"__TEXT/__text"} and text_section["type"] == 0
                            and text_section["bytes"] == 0 and text_section["sha256"] == hashlib.sha256(b"").hexdigest())
            if not empty_lookup:
                raise ValueError("native Mach-O has no executable text")
        after = os.fstat(stream.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("native Mach-O changed during section observation")
    return {"schema": 1, "architecture": architecture, "filetype": filetype, "cpu_subtype": subtype,
            "flags": flags, "sections": sections, "libraries": libraries, "rpaths": rpaths, "identifier": identifier,
            "deployment": deployment}
