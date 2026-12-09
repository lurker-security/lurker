"""Read AMD64 ELF library names without loading or executing the input."""


def dynamic_strings(data, loads, address, size):
    end = address + size
    ranges = sorted((max(address, base), min(end, base + length), offset - base)
                    for offset, base, length in loads if base < end and address < base + length and length)
    cursor = address
    strings = bytearray()
    for start, stop, file_delta in ranges:
        if start != cursor:
            raise ValueError('ELF dynamic strings have no unique file-backed mapping')
        strings.extend(data[start + file_delta:stop + file_delta])
        cursor = stop
    if cursor != end:
        raise ValueError('ELF dynamic strings have no unique file-backed mapping')
    return bytes(strings)


def elf_library_names(data):
    if type(data) is not bytes:
        raise ValueError('ELF input must be immutable bytes')
    if not data.startswith(b'\x7fELF'):
        return None
    if (not 64 <= len(data) <= 512 * 1024**2 or data[4:7] != b'\x02\x01\x01'
            or int.from_bytes(data[18:20], 'little') != 62
            or int.from_bytes(data[16:18], 'little') not in {1, 2, 3}
            or int.from_bytes(data[20:24], 'little') != 1
            or int.from_bytes(data[52:54], 'little') != 64):
        raise ValueError('unsupported or incomplete AMD64 ELF header')
    offset = int.from_bytes(data[32:40], 'little')
    width = int.from_bytes(data[54:56], 'little')
    count = int.from_bytes(data[56:58], 'little')
    if count == 0:
        return {'needed': [], 'soname': None}
    if width != 56 or count > 1024 or offset < 64 or offset + width * count > len(data):
        raise ValueError('ELF program header table exceeds its bounds')
    loads, dynamic = [], []
    for index in range(count):
        header = data[offset + index * width:offset + (index + 1) * width]
        kind = int.from_bytes(header[:4], 'little')
        start = int.from_bytes(header[8:16], 'little')
        address = int.from_bytes(header[16:24], 'little')
        size = int.from_bytes(header[32:40], 'little')
        if kind in {1, 2} and start + size > len(data):
            raise ValueError('ELF load or dynamic segment exceeds the file')
        if kind == 1:
            loads.append((start, address, size))
        elif kind == 2:
            dynamic.append((start, size))
    if not dynamic:
        return {'needed': [], 'soname': None}
    if len(dynamic) != 1 or not 16 <= dynamic[0][1] <= 16 * 65536 or dynamic[0][1] % 16:
        raise ValueError('ELF dynamic table is ambiguous or unbounded')
    start, size = dynamic[0]
    values, names, terminated = {}, [], False
    for index in range(start, start + size, 16):
        tag = int.from_bytes(data[index:index + 8], 'little', signed=True)
        value = int.from_bytes(data[index + 8:index + 16], 'little')
        if tag == 0:
            terminated = True
            break
        if tag == 1:
            names.append(value)
        elif tag in {5, 10, 14}:
            if tag in values:
                raise ValueError('ELF dynamic string metadata is duplicated')
            values[tag] = value
    if not terminated:
        raise ValueError('ELF dynamic table lacks its terminator')
    if not names and 14 not in values:
        return {'needed': [], 'soname': None}
    if 5 not in values or 10 not in values or not 1 <= values[10] <= 16 * 1024**2:
        raise ValueError('ELF dynamic string table is missing or unbounded')
    strings = dynamic_strings(data, loads, values[5], values[10])
    if strings[0] != 0:
        raise ValueError('ELF dynamic string table lacks its initial null byte')
    def read_name(index):
        if not 0 < index < len(strings):
            raise ValueError('ELF library name starts outside its string table')
        end = strings.find(b'\x00', index)
        if end < 0 or not 1 <= end - index <= 255:
            raise ValueError('ELF library name is empty, excessive or unterminated')
        name = strings[index:end]
        if any(char < 33 or char > 126 or char in b'/\\:' for char in name) or name in {b'.', b'..'}:
            raise ValueError('ELF library name is not a plain native filename')
        return name.decode('ascii')
    return {'needed': sorted({read_name(index) for index in names}),
            'soname': read_name(values[14]) if 14 in values else None}
