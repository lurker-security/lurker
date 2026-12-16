import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from lurker_lab.common.formats.mach_o import inspect_macho


def image(code=b'fixed native executable text', cpu=0x0100000C, extra_command=b'', deployment=26 << 16, *, filetype=2):
    build = struct.pack('<IIIIII', 0x32, 24, 1, deployment, 27 << 16, 0) if deployment is not None else b''
    command_bytes = 152 + len(extra_command) + len(build)
    offset = 512
    size = offset + len(code)
    count = 1 + bool(build)
    cursor = 0
    while cursor < len(extra_command):
        count += 1
        cursor += struct.unpack_from('<I', extra_command, cursor + 4)[0]
    header = struct.pack('<IIIIIIII', 0xFEEDFACF, cpu, 0, filetype, count, command_bytes, 0x200085, 0)
    segment = struct.pack('<II16sQQQQiiII', 0x19, 152, b'__TEXT', 0x100000000, 4096, 0, size, 7, 5, 1, 0)
    section = struct.pack('<16s16sQQIIIIIIII', b'__text', b'__TEXT', 0x100000000 + offset, len(code), offset, 2, 0, 0, 0x80000400, 0, 0, 0)
    return (header + segment + section + build + extra_command).ljust(offset, b'\0') + code


def linkage(command, name):
    minimum = 12 if command == 0x8000001C else 24
    data = name.encode() + b'\0'
    length = (minimum + len(data) + 7) // 8 * 8
    fields = struct.pack('<III', command, length, minimum)
    if minimum == 24:
        fields += struct.pack('<III', 0, 0x10000, 0x10000)
    return (fields + data).ljust(length, b'\0')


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

    def test_native_linkages_and_runtime_paths_are_independently_observed(self):
        result = self.inspect(image(extra_command=linkage(0xC, '/usr/lib/libSystem.B.dylib')))
        self.assertEqual(result['libraries'], [{'command': 0xC, 'name': '/usr/lib/libSystem.B.dylib',
                                              'current_version': 0x10000, 'compatibility_version': 0x10000}])
        self.assertEqual(self.inspect(image(extra_command=linkage(0x8000001C, '@loader_path')))['rpaths'], ['@loader_path'])
        self.assertEqual(self.inspect(image(extra_command=linkage(0xD, '@rpath/libprobe.dylib')))['identifier']['name'], '@rpath/libprobe.dylib')

    def test_only_the_protected_empty_jdk_lookup_library_can_omit_code(self):
        lookup = linkage(0xD, '@rpath/libsyslookup.dylib')
        system = linkage(0xC, '/usr/lib/libSystem.B.dylib')
        paths = linkage(0x8000001C, '@loader_path') + linkage(0x8000001C, '@loader_path/server')
        valid = image(b'', extra_command=lookup + system + paths, filetype=6)
        self.path = self.path.with_name('libsyslookup.dylib')
        with self.assertRaisesRegex(ValueError, 'no executable text'):
            self.inspect(valid)
        self.path = self.path.parent / 'backends/cryptomator/runtime/lib/libsyslookup.dylib'
        self.path.parent.mkdir(parents=True)
        observed = self.inspect(valid)
        self.assertEqual(observed['sections']['__TEXT/__text']['sha256'], hashlib.sha256(b'').hexdigest())
        for invalid in (image(b'', extra_command=lookup + system + paths),
                        image(b'', extra_command=lookup + paths, filetype=6),
                        image(b'', extra_command=lookup + system, filetype=6)):
            with self.assertRaisesRegex(ValueError, 'no executable text'):
                self.inspect(invalid)

    def test_native_deployment_targets_include_legacy_headers_and_reject_other_platforms(self):
        self.assertEqual(self.inspect(image())['deployment']['minimum'], [26, 0, 0])
        legacy = struct.pack('<IIII', 0x24, 16, 12 << 16, 26 << 16)
        self.assertEqual(self.inspect(image(deployment=None, extra_command=legacy))['deployment']['minimum'], [12, 0, 0])
        with self.assertRaises(ValueError):
            self.inspect(image(extra_command=legacy))
        for extra in (struct.pack('<IIIIII', 0x32, 24, 2, 26 << 16, 27 << 16, 0),
                      struct.pack('<IIIIII', 0x32, 24, 1, 26 << 16, 27 << 16, 1)):
            with self.assertRaises(ValueError):
                self.inspect(image(deployment=None, extra_command=extra))
        with self.assertRaises(ValueError):
            self.inspect(image(deployment=28 << 16))

    def test_linkage_names_cannot_overlap_fields_or_lack_termination(self):
        valid = linkage(0xC, '/usr/lib/libSystem.B.dylib')
        for bad in (valid[:8] + struct.pack('<I', 8) + valid[12:], valid[:-1] + b'x', linkage(0xC, 'bad\npath')):
            with self.assertRaises(ValueError):
                self.inspect(image(extra_command=bad))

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
