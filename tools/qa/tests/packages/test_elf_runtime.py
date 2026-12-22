import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.packages.elf_runtime import MAX_FILE, observe_elf, parse_ldd, runtime_manifest


def write_elf(path, interpreter=b'/libexec/fixture-loader\x00', order='<', count=1):
    ident = b'\x7fELF\x02' + (b'\x01' if order == '<' else b'\x02') + b'\x01' + bytes(9)
    header = struct.pack(order + '16sHHIQQQIHHHHHH', ident, 2, 62, 1, 0, 64, 0, 0, 64, 56, count, 0, 0, 0)
    program = struct.pack(order + 'IIQQQQQQ', 3 if interpreter is not None else 1, 0, 64 + 56 * count, 0, 0,
                          len(interpreter or b''), len(interpreter or b''), 1)
    path.write_bytes(header + program * count + (interpreter or b''))
    path.chmod(0o755)
    return path


class ELFRuntimeControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.executable = write_elf(self.root / 'program')

    def test_interpreter_and_inode_digest_are_bound_for_both_byte_orders(self):
        for order, label in (('<', 'little'), ('>', 'big')):
            write_elf(self.executable, order=order)
            observed = observe_elf(str(self.executable))
            self.assertEqual(observed['elf'], {'class': 64, 'byte_order': label, 'machine': 62, 'type': 2,
                                                'interpreter': '/libexec/fixture-loader'})
            self.assertEqual(observed['path'], observed['source'])
            self.assertEqual(len(observed['sha256']), 64)
            self.assertEqual(observed['identity']['inode'], self.executable.stat().st_ino)

    def test_selected_symlink_name_keeps_canonical_source_bytes(self):
        link = self.root / 'alias'
        link.symlink_to(self.executable.name)
        observed = observe_elf(str(link))
        self.assertEqual(observed['path'], str(link))
        self.assertEqual(observed['source'], str(self.executable))
        self.assertEqual(observed['sha256'], observe_elf(str(self.executable))['sha256'])

    def test_static_object_needs_no_loader_invocation(self):
        write_elf(self.executable, interpreter=None)
        result = runtime_manifest(str(self.executable), 'Linux', lambda argv: self.fail('must not run ldd'))
        self.assertEqual(len(result['files']), 1)
        self.assertIsNone(result['loader_output_sha256'])

    def test_duplicate_unterminated_relative_and_embedded_nul_interpreters_are_rejected(self):
        for value in (b'no-absolute\x00', b'/missing-terminator', b'/first\x00/second\x00', b'/a/../b\x00'):
            write_elf(self.executable, interpreter=value)
            with self.assertRaises(ValueError):
                observe_elf(str(self.executable))
        write_elf(self.executable, count=2)
        with self.assertRaisesRegex(ValueError, 'more than one'):
            observe_elf(str(self.executable))

    def test_truncated_and_oversized_program_tables_are_rejected(self):
        original = self.executable.read_bytes()
        for data in (original[:60], original[:100], original[:56] + struct.pack('<H', 129) + original[58:]):
            self.executable.write_bytes(data)
            with self.assertRaises(ValueError):
                observe_elf(str(self.executable))

    def test_non_elf_setuid_and_sparse_oversize_inputs_are_rejected(self):
        self.executable.write_bytes(b'#!/bin/sh\n' + b'x'*100)
        with self.assertRaises(ValueError):
            observe_elf(str(self.executable))
        write_elf(self.executable)
        self.executable.chmod(0o4755)
        with self.assertRaisesRegex(ValueError, 'ordinary regular'):
            observe_elf(str(self.executable))
        self.executable.chmod(0o755)
        with self.executable.open('r+b') as output:
            output.truncate(MAX_FILE + 1)
        with self.assertRaisesRegex(ValueError, 'bounded'):
            observe_elf(str(self.executable))

    def test_linux_loader_paths_include_loader_alias_targets_and_skip_only_vdso(self):
        text = '\tlinux-vdso.so.1 (0x123)\nlibc.so.6 => /usr/lib/libc.so.6 (0x456)\n/lib64/ld-linux.so.2 => /usr/lib64/ld-linux.so.2 (0x789)\n'
        paths = ['/usr/lib/libc.so.6', '/usr/lib64/ld-linux.so.2']
        self.assertEqual(parse_ldd('Linux', '/usr/bin/program', text), {p: p for p in paths})

    def test_bsd_loader_headers_and_indirect_objects_are_preserved(self):
        for system, suffix in (('FreeBSD', ' (0x123)'), ('DragonFly', ' (0x123)'), ('NetBSD', '')):
            text = '/usr/bin/program:\n\tlibc.so.7 => /lib/libc.so.7' + suffix + '\n'
            if system == 'FreeBSD':
                text += '\t[vdso] (0xabc)\n'
            self.assertEqual(parse_ldd(system, '/usr/bin/program', text), {'/lib/libc.so.7': '/lib/libc.so.7'})

    def test_openbsd_table_requires_complete_numeric_fields_and_absolute_names(self):
        text = '/usr/bin/program:\n Start End Type Open Ref GrpRef Name\n000001 000002 exe 2 0 0 /usr/bin/program\n000003 000004 rlib 0 1 0 /usr/lib/libc.so.104.0\n000005 000006 ld.so 0 1 0 /usr/libexec/ld.so\n'
        paths = ['/usr/lib/libc.so.104.0', '/usr/libexec/ld.so']
        self.assertEqual(parse_ldd('OpenBSD', '/usr/bin/program', text), {p: p for p in paths})
        with self.assertRaisesRegex(ValueError, 'complete object'):
            parse_ldd('OpenBSD', '/usr/bin/program', text.replace('rlib 0 1 0', 'rlib ? 1 0'))

    def test_missing_libraries_unknown_diagnostics_empty_and_unbounded_outputs_are_rejected(self):
        for text in ('libc.so.6 => not found\n', 'unknown native diagnostic\n', '', 'x'*(1024*1024+1), '\n'*513):
            with self.assertRaises(ValueError):
                parse_ldd('Linux', '/usr/bin/program', text)
        with self.assertRaisesRegex(ValueError, 'heading'):
            parse_ldd('NetBSD', '/usr/bin/program', 'libc.so.12 => /lib/libc.so.12\n')

    def test_runtime_manifest_binds_entry_loader_and_each_resolved_dependency(self):
        loader = write_elf(self.root / 'loader', interpreter=None)
        library = write_elf(self.root / 'libfixture.so.1', interpreter=None)
        write_elf(self.executable, interpreter=os.fsencode(loader) + b'\x00')
        calls = []
        def query(argv):
            calls.append(argv)
            return {'exit': 0, 'stdout': 'fixture.so.1 => ' + str(library) + ' (0x123)\n', 'stderr': ''}
        result = runtime_manifest(str(self.executable), 'Linux', query)
        self.assertEqual(calls, [['/usr/bin/ldd', str(self.executable)]])
        self.assertEqual([item['path'] for item in result['files']], sorted(map(str, (self.executable, loader, library))))
        self.assertIsNotNone(result['loader_output_sha256'])

    def test_linux_loader_keeps_the_requested_name_and_pins_the_versioned_source(self):
        loader = write_elf(self.root / 'loader', interpreter=None)
        write_elf(self.executable, interpreter=os.fsencode(loader) + b'\x00')
        directory = self.root / 'glibc-hwcaps/x86-64-v3'
        directory.mkdir(parents=True)
        source = write_elf(directory / 'libsqlite3.so.3.54.1', interpreter=None)
        target = directory / 'libsqlite3.so.0'
        line = f'{target.name} => {source} (0x123)\n'
        runtime = runtime_manifest(str(self.executable), 'Linux', lambda _: dict(exit=0, stdout=line, stderr=''))
        [record] = [item for item in runtime['files'] if item['path'] == str(target)]
        self.assertEqual(record, observe_elf(str(source)) | {'path': str(target)})
        self.assertFalse(target.exists())
        for invalid in (line.replace(target.name, '../libsqlite3.so.0'), line.replace(target.name, 'libssl.so.3'),
                        line + line.replace('3.54.1', '3.54.2')):
            with self.assertRaises(ValueError):
                parse_ldd('Linux', str(self.executable), invalid)

    def test_failed_or_stderr_loader_query_cannot_supply_a_manifest(self):
        for result in ({'exit': 1, 'stdout': '', 'stderr': ''}, {'exit': 0, 'stdout': '', 'stderr': 'warning'}):
            with self.assertRaisesRegex(ValueError, 'unambiguous'):
                runtime_manifest(str(self.executable), 'Linux', lambda argv: result)

    def test_shared_object_interpreter_alias_is_included_even_when_ldd_omits_it(self):
        loader = write_elf(self.root / 'loader', interpreter=None)
        additional = write_elf(self.root / 'loader-alias', interpreter=None)
        library = write_elf(self.root / 'libfixture.so.1', interpreter=os.fsencode(additional) + b'\x00')
        write_elf(self.executable, interpreter=os.fsencode(loader) + b'\x00')
        result = runtime_manifest(str(self.executable), 'Linux', lambda argv: {
            'exit': 0, 'stdout': 'fixture.so.1 => ' + str(library) + ' (0x123)\n', 'stderr': ''})
        self.assertEqual({item['path'] for item in result['files']}, set(map(str, (self.executable, loader, library, additional))))

    def test_loader_query_cannot_change_the_original_entry_bytes(self):
        loader = write_elf(self.root / 'loader', interpreter=None)
        write_elf(self.executable, interpreter=os.fsencode(loader) + b'\x00')
        def query(argv):
            with self.executable.open('ab') as output:
                output.write(b'changed source')
            return {'exit': 0, 'stdout': str(loader) + ' (0x123)\n', 'stderr': ''}
        with self.assertRaisesRegex(ValueError, 'changed during native loader'):
            runtime_manifest(str(self.executable), 'Linux', query)

    def test_different_abi_library_and_nonexecutable_entry_are_rejected(self):
        loader = write_elf(self.root / 'loader', interpreter=None, order='>')
        write_elf(self.executable, interpreter=os.fsencode(loader) + b'\x00')
        with self.assertRaisesRegex(ValueError, 'different machine ABI'):
            runtime_manifest(str(self.executable), 'Linux', lambda argv: {'exit': 0, 'stdout': str(loader) + ' (0x123)\n', 'stderr': ''})
        self.executable.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'executable permission'):
            runtime_manifest(str(self.executable), 'Linux', lambda argv: None)

    def test_root_and_unsupported_system_cannot_run_loader_observation(self):
        with patch('lurker_lab.suites.packages.elf_runtime.os.geteuid', return_value=0):
            with self.assertRaisesRegex(ValueError, 'login-user'):
                runtime_manifest(str(self.executable), 'Linux', lambda argv: None)
        with self.assertRaisesRegex(ValueError, 'supported'):
            runtime_manifest(str(self.executable), 'Darwin', lambda argv: None)
