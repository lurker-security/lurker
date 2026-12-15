import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import unittest

from lurker_lab.common.formats.elf_libraries import elf_library_names


def elf_fixture(needed=('libbase.so.1',), soname='libprivate.so.2'):
    strings, indices = bytearray(b'\0'), []
    for name in (*needed, *((soname,) if soname is not None else ())):
        indices.append(len(strings)); strings.extend(name.encode('ascii') + b'\0')
    entries = [(5, 0x400300), (10, len(strings))]
    entries.extend((1, value) for value in indices[:len(needed)])
    if soname is not None: entries.append((14, indices[-1]))
    entries.append((0, 0))
    data = bytearray(0x300 + len(strings))
    data[:16] = b'\x7fELF\x02\x01\x01\x09' + b'\0' * 8
    struct.pack_into('<HHI', data, 16, 3, 62, 1)
    struct.pack_into('<Q', data, 32, 64)
    struct.pack_into('<HHH', data, 52, 64, 56, 2)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 4, 0, 0x400000, 0, len(data), len(data), 4096)
    struct.pack_into('<IIQQQQQQ', data, 120, 2, 6, 0x100, 0x400100, 0, len(entries)*16, len(entries)*16, 8)
    for index, (tag, value) in enumerate(entries): struct.pack_into('<qQ', data, 0x100 + index*16, tag, value)
    data[0x300:] = strings
    return bytes(data)


class ElfLibraryTests(unittest.TestCase):
    def test_needed_names_and_soname_come_from_the_mapped_dynamic_strings(self):
        self.assertEqual(elf_library_names(elf_fixture(('libbase.so.1', 'libbase.so.1', 'libnext.so'))),
                         {'needed': ['libbase.so.1', 'libnext.so'], 'soname': 'libprivate.so.2'})

    def test_non_elf_and_static_elf_do_not_claim_shared_libraries(self):
        self.assertIsNone(elf_library_names(b'not an ELF input'))
        data = bytearray(elf_fixture());struct.pack_into('<H', data, 56, 0)
        self.assertEqual(elf_library_names(bytes(data)), {'needed': [], 'soname': None})
        self.assertEqual(elf_library_names(elf_fixture((), None)), {'needed': [], 'soname': None})

    def test_truncated_foreign_and_excessive_header_tables_are_rejected(self):
        for position, value, width in ((4, 1, 1), (5, 2, 1), (18, 183, 2), (52, 63, 2),
                                       (54, 55, 2), (56, 65535, 2), (32, 1<<63, 8)):
            data = bytearray(elf_fixture());data[position:position+width] = value.to_bytes(width, 'little')
            with self.subTest(position=position), self.assertRaises(ValueError): elf_library_names(bytes(data))
        with self.assertRaises(ValueError): elf_library_names(b'\x7fELF')

    def test_out_of_file_segments_and_unterminated_dynamic_tables_are_rejected(self):
        for location, value in ((96, 1<<40), (152, 15), (0x140, 21)):
            data = bytearray(elf_fixture());struct.pack_into('<Q', data, location, value)
            with self.subTest(location=location), self.assertRaises(ValueError): elf_library_names(bytes(data))

    def test_missing_duplicate_and_unmapped_dynamic_string_metadata_are_rejected(self):
        for location, value in ((0x100, 21), (0x108, 0x900000), (0x118, 0), (0x120, 5)):
            data = bytearray(elf_fixture());struct.pack_into('<Q', data, location, value)
            with self.subTest(location=location), self.assertRaises(ValueError): elf_library_names(bytes(data))

    def test_two_file_backed_mappings_cannot_select_different_string_authorities(self):
        data = bytearray(elf_fixture());struct.pack_into('<H', data, 56, 3)
        data[176:232] = data[64:120]
        with self.assertRaisesRegex(ValueError, 'unique'): elf_library_names(bytes(data))

    def test_dynamic_strings_can_span_adjacent_file_backed_segments(self):
        data = bytearray(elf_fixture())
        split = 0x307
        struct.pack_into('<H', data, 56, 3)
        struct.pack_into('<QQ', data, 96, split, split)
        struct.pack_into('<IIQQQQQQ', data, 176, 1, 4, split, 0x400000 + split, 0,
                         len(data) - split, len(data) - split, 4096)
        self.assertEqual(elf_library_names(bytes(data)), elf_library_names(elf_fixture()))
        struct.pack_into('<Q', data, 192, 0x400000 + split + 1)
        with self.assertRaisesRegex(ValueError, 'unique'):
            elf_library_names(bytes(data))

    def test_library_names_are_bounded_terminated_native_filenames(self):
        for name in ('../escape.so', '/absolute.so', 'lib:other.so', '', 'x'*256):
            with self.subTest(name=name), self.assertRaises(ValueError): elf_library_names(elf_fixture((name,)))
        data = bytearray(elf_fixture());data[-1] = ord('x')
        with self.assertRaisesRegex(ValueError, 'unterminated'): elf_library_names(bytes(data))

    @unittest.skipUnless(platform.system() in {'Linux', 'FreeBSD', 'DragonFly'}, 'requires a native AMD64 ELF interpreter')
    def test_actual_native_python_agrees_with_the_host_readelf(self):
        tool = shutil.which('readelf') or shutil.which('llvm-readelf')
        if tool is None: self.skipTest('native readelf is unavailable')
        with open(sys.executable, 'rb') as stream: observed = elf_library_names(stream.read())
        output = subprocess.check_output([tool, '-d', sys.executable], text=True,
                                         env=os.environ | {'LC_ALL': 'C'}, timeout=30)
        needed = sorted(set(re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', output)))
        soname = re.findall(r'\(SONAME\).*?\[([^\]]+)\]', output)
        self.assertEqual(observed, {'needed': needed, 'soname': soname[0] if soname else None})


if __name__ == '__main__':
    unittest.main()
