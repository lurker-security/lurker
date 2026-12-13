"""Inspect a supplied NetBSD pkgsrc TGZ without extracting or running its payload."""

import struct

from .elf_libraries import dynamic_strings, elf_library_names


LOADER = '/usr/libexec/ld.elf_so'
LIBRARIES = {'/lib', '/usr/lib', '/usr/pkg/lib', '/usr/X11R7/lib'}


def executable_dependencies(data):
    """Read the ELF interpreter and search paths alongside the actual DT_NEEDED set."""
    libraries = elf_library_names(data)
    if (not libraries or not libraries['needed'] or data[7] not in (0, 2)
            or int.from_bytes(data[16:18], 'little') not in (2, 3)):
        raise ValueError('expected a dynamic NetBSD amd64 executable')
    # elf_library_names has checked the program headers and dynamic table bounds.
    start = int.from_bytes(data[32:40], 'little')
    count = int.from_bytes(data[56:58], 'little')
    interpreters, loads, paths, strings = [], [], [], {}
    for index in range(count):
        kind, _, offset, address, _, size, _, _ = struct.unpack_from('<IIQQQQQQ', data, start + index * 56)
        if kind == 1:
            loads.append((offset, address, size))
        elif kind == 3:
            if size != len(LOADER) + 1:
                raise ValueError('unexpected NetBSD interpreter size')
            interpreters.append(data[offset:offset + size])
        elif kind == 2:
            for tag, value in struct.iter_unpack('<qQ', data[offset:offset + size]):
                if tag == 0:
                    break
                if tag in (5, 10):
                    strings[tag] = value
                if tag in (15, 29):
                    paths.append(value)
    if interpreters != [LOADER.encode() + b'\0']:
        raise ValueError('NetBSD executable requires its native interpreter')
    if paths:
        table = dynamic_strings(data, loads, strings[5], strings[10])
        for offset in paths:
            end = table.find(b'\0', offset)
            if not 0 < end - offset <= 4096 or not set(table[offset:end].decode('ascii').split(':')) <= LIBRARIES:
                raise ValueError('unsafe NetBSD ELF library search path')
    return set(libraries['needed']) | {LOADER}
