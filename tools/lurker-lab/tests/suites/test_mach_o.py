import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from lurker_lab.suites.mach_o import inspect_macho


def image(code=b'fixed native executable text', cpu=0x0100000C, extra_command=b''):
    command_bytes = 152 + len(extra_command)
    offset = 256
    size = offset + len(code)
    header = struct.pack('<IIIIIIII', 0xFEEDFACF, cpu, 0, 2, 1 + bool(extra_command), command_bytes, 0x200085, 0)
    segment = struct.pack('<II16sQQQQiiII', 0x19, 152, b'__TEXT', 0x100000000, 4096, 0, size, 7, 5, 1, 0)
    section = struct.pack('<16s16sQQIIIIIIII', b'__text', b'__TEXT', 0x100000100, len(code), offset, 2, 0, 0, 0x80000400, 0, 0, 0)
    return (header + segment + section + extra_command).ljust(offset, b'\0') + code


class NativeMachOSectionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / 'native-image'

    def inspect(self, data):
        self.path.write_bytes(data)
        return inspect_macho(self.path)

    def test_arm64_code_sections_have_independent_content_identities(self):
        result = self.inspect(image())
        self.assertEqual(result['architecture'], 'arm64')
        self.assertEqual(result['sections']['__TEXT/__text']['sha256'], hashlib.sha256(b'fixed native executable text').hexdigest())
        changed = self.inspect(image(b'changed executable bytes'))
        self.assertNotEqual(result['sections'], changed['sections'])

    def test_signing_metadata_does_not_replace_the_compiled_section_identity(self):
        before = self.inspect(image())
        after = self.inspect(image(extra_command=struct.pack('<IIII', 0x1D, 16, 0, 0)))
        self.assertEqual(before['sections'], after['sections'])

    def test_universal_arm64_slice_is_selected_without_cross_architecture_credit(self):
        arm, intel = image(), image(b'intel text', cpu=0x01000007)
        header = struct.pack('>IIIIIII', 0xCAFEBABE, 2, 0x0100000C, 0, 4096, len(arm), 12)
        header += struct.pack('>IIIII', 0x01000007, 0, 8192, len(intel), 12)
        result = self.inspect(header.ljust(4096,b'\0') + arm + b'\0'*(8192-4096-len(arm)) + intel)
        self.assertEqual(result['architecture'], 'arm64')
        self.assertEqual(result['sections'], self.inspect(arm)['sections'])

    def test_bad_target_truncated_commands_and_outside_section_are_rejected(self):
        for data in (image(cpu=0x01000007), image()[:40], image()[:160], image()[:260]):
            with self.assertRaises(ValueError):
                self.inspect(data)

    def test_universal_architectures_cannot_overlap_or_be_ambiguous(self):
        arm = image()
        for offset in (4096, 8192):
            header = struct.pack('>IIIIIII', 0xCAFEBABE, 2, 0x0100000C, 0, 4096, len(arm), 12)
            header += struct.pack('>IIIII', 0x0100000C, 0, offset, len(arm), 12)
            data = header.ljust(4096,b'\0') + arm
            if offset == 8192:data = data.ljust(8192,b'\0') + arm
            with self.assertRaises(ValueError):self.inspect(data)
