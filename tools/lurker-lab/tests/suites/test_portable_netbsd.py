import struct
import unittest

from lurker_lab.suites import portable_netbsd as reader
from test_elf_libraries import elf_fixture


def executable(*needed, loader=reader.LOADER, rpath=None):
    data = bytearray(elf_fixture(needed, rpath))
    data[7] = 0
    if rpath is not None:
        # Use the synthetic SONAME string as a DT_RPATH.
        struct.pack_into('<Q', data, 0x100 + 16 * (2 + len(needed)), 15)
    struct.pack_into('<H', data, 56, 3)
    struct.pack_into('<IIQQQQQQ', data, 176, 3, 4, len(data), 0, 0, len(loader) + 1, 0, 1)
    return bytes(data) + loader.encode() + b'\0'


class ExecutableTests(unittest.TestCase):
    def test_reads_native_libraries_without_executing_the_file(self):
        binary = executable('libc.so.12', rpath='/usr/pkg/lib:/usr/X11R7/lib')
        self.assertEqual(reader.executable_dependencies(binary), {'libc.so.12', reader.LOADER})

    def test_rejects_unsafe_search_paths_and_foreign_interpreter(self):
        for options in ({'loader': '/usr/libexec/ld.other'}, {'rpath': '/tmp'}, {'rpath': '/usr/lib:'}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                reader.executable_dependencies(executable('libc.so.12', **options))
