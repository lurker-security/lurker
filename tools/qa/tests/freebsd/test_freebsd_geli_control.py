"""Fixture controller refusal paths with no native device commands."""

import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.freebsd import freebsd_geli_control as control


class GeliControlFailureChecks(unittest.TestCase):
    def execute(self, fault):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        owner = {'token': 'a'*32}
        calls = []
        root = base / owner['token']
        def query(journal, label, argv, **kwargs):
            calls.append(argv)
            out, code = b'', 0
            if label.endswith('geom-before'):
                out = b'original native inventory'
            elif label.endswith('geom-after'):
                out = b'changed native inventory' if fault == 'inventory' else b'original native inventory'
            elif label.endswith('md-attach'):
                out = b'not-a-unit\n' if fault == 'attachment-ambiguous' else b'md7\n'
                if fault == 'attachment-refused':
                    code = 1
            elif label.endswith('md-owner'):
                info = (root / 'image').stat()
                inode = info.st_ino + (1 if fault == 'kernel-source-mismatch' else 0)
                out = ('Geom name: md7\nProviders:\n1. Name: md7\nMediasize: 536870912 (512M)\n'
                       'Sectorsize: 512\nMode: r0w0e0\ntype: vnode\naccess: read-write\nlength: 536870912\n'
                       'ident: MD-DEV' + str(info.st_dev) + '-INO' + str(inode) + '\nunit: 7\n').encode()
            elif label.endswith('geli-owner'):
                parent = 'md8' if fault == 'geli-source-mismatch' else 'md7'
                out = ('Geom name: md7.eli\nState: ACTIVE\nEncryptionAlgorithm: AES-XTS\nKeyLength: 256\n'
                       'Crypto: software\nVersion: 7\nUsedKey: 0\nFlags: AUTORESIZE\nKeysAllocated: 1\nKeysTotal: 1\n'
                       'Providers:\n1. Name: md7.eli\nMediasize: 536866816\nSectorsize: 4096\nMode: r0w0e0\n'
                       'Consumers:\n1. Name: ' + parent + '\nMediasize: 536870912\nSectorsize: 512\nMode: r1w1e1\n').encode()
            elif label.endswith('ufs2-superblock'):
                out = (b'magic\t19540119 (UFS2)\nsuperblock location\t65536\tid\t[ 6b18db9c 12b32089 ]\n'
                       b'ncg\t4\tsize\t131071\tblocks\t126886\nbsize\t32768\tshift\t15\tmask\t0xffff8000\n'
                       b'fsize\t4096\tshift\t12\tmask\t0xfffff000\nfrag\t8\tshift\t3\tfsbtodb\t3\n')
                if fault == 'wrong-filesystem':
                    out = out.replace(b'19540119 (UFS2)', b'11954 (UFS1)')
            directory = journal / label
            directory.mkdir()
            stdout, stderr = directory / 'stdout', directory / 'stderr'
            stdout.write_bytes(out)
            stderr.write_bytes(b'')
            return {'exit': code, 'stdout': {'path': str(stdout)}, 'stderr': {'path': str(stderr)}}
        children = []
        credentials = []
        def private_operation(journal, unit, action, credential):
            calls.append(['private-geli-' + action])
            credentials.append(credential)
            if fault == 'pending-' + action:
                children.append(Mock(poll=Mock(return_value=None)))
                raise RuntimeError('fixed simulated pending native operation')
            if len(credentials) > 1:
                self.assertEqual(credentials[0], credential)
            return {'exit': 1 if fault == action + '-refused' else 0, 'stdin_closed': True, 'output': 'discard'}
        def save(path, value):
            Path(path).write_text(json.dumps(value))
        with patch.object(control, 'guard_owner', return_value=owner), \
             patch.object(control, 'root_directory', return_value=base), \
             patch.object(control, 'root_path', side_effect=lambda value, *args: Path(value)), \
             patch('pathlib.Path.resolve', autospec=True, side_effect=lambda path, **kwargs: path), \
             patch('platform.system', return_value='FreeBSD'), \
             patch.object(control, 'native_query', side_effect=query), \
             patch.object(control, 'private_geli_operation', side_effect=private_operation), \
             patch.object(control, 'read_geli_smoke_profile', return_value={'fixed': True}), \
             patch.object(control, 'decode_geli_smoke_profile', side_effect=ValueError('checksum refused')), \
             patch.object(control, 'save_record', side_effect=save), \
             patch.object(control, '_probe_children', children, create=True):
            value = control.geli_profile_control({'schema': 1, 'lock': owner})
        return value, calls, root

    def test_refused_attachment_keeps_the_source_without_a_replacement_or_detach(self):
        value, calls, root = self.execute('attachment-refused')
        self.assertEqual((value['status'], value['clean']), ('FAIL', False))
        self.assertTrue((root / 'image').exists())
        self.assertEqual(sum('-a' in argv for argv in calls), 1)
        self.assertFalse(any('-d' in argv for argv in calls))

    def test_ambiguous_attachment_keeps_the_source_and_does_not_guess_a_unit(self):
        value, calls, root = self.execute('attachment-ambiguous')
        self.assertEqual((value['status'], value['clean']), ('FAIL', False))
        self.assertTrue((root / 'image').exists())
        self.assertFalse(any('-d' in argv for argv in calls))

    def test_completed_failed_initializer_allows_owned_md_cleanup_without_changing_failure(self):
        value, calls, root = self.execute('init-refused')
        self.assertEqual((value['status'], value['clean'], value['init']['exit']), ('FAIL', True, 1))
        self.assertFalse((root / 'image').exists())
        self.assertEqual([argv for argv in calls if '-d' in argv], [['/sbin/mdconfig', '-d', '-u', 'md7']])

    def test_pending_original_initializer_prevents_device_and_source_removal(self):
        value, calls, root = self.execute('pending-init')
        self.assertEqual((value['status'], value['clean']), ('FAIL', False))
        self.assertTrue((root / 'image').exists())
        self.assertFalse(any('-d' in argv for argv in calls))

    def test_pending_or_refused_attachment_keeps_source_without_guessing_crypto_release(self):
        for fault in ('pending-attach', 'attach-refused'):
            with self.subTest(fault=fault):
                value, calls, root = self.execute(fault)
                self.assertEqual((value['status'], value['clean']), ('FAIL', False))
                self.assertTrue((root / 'image').exists())
                self.assertFalse(any('-d' in argv or 'detach' in argv for argv in calls))
                self.assertEqual(calls.count(['private-geli-attach']), 1)

    def test_changed_geli_consumer_prevents_crypto_and_md_detach(self):
        value, calls, root = self.execute('geli-source-mismatch')
        self.assertEqual((value['status'], value['clean']), ('FAIL', False))
        self.assertTrue((root / 'image').exists())
        self.assertFalse(any('-d' in argv or 'detach' in argv for argv in calls))

    def test_original_crypto_detaches_before_original_md_and_source_retirement(self):
        value, calls, root = self.execute(None)
        self.assertEqual((value['status'], value['clean']), ('PASS', True))
        self.assertTrue(value['geli_detached'])
        self.assertFalse((root / 'image').exists())
        self.assertLess(calls.index(['/sbin/geli', 'detach', '/dev/md7.eli']),
                        calls.index(['/sbin/mdconfig', '-d', '-u', 'md7']))

    def test_filesystem_refusal_keeps_first_failure_after_ordered_native_release(self):
        value, calls, root = self.execute('wrong-filesystem')
        self.assertEqual((value['status'], value['clean']), ('FAIL', True))
        self.assertEqual(value['error_type'], 'ValueError')
        self.assertTrue(value['geli_detached'])
        self.assertFalse((root / 'image').exists())
        self.assertEqual(calls.count(['/sbin/newfs', '-O', '2', '/dev/md7.eli']), 1)

    def test_kernel_source_mismatch_withholds_initialization_and_device_removal(self):
        value, calls, root = self.execute('kernel-source-mismatch')
        self.assertEqual((value['status'], value['clean']), ('FAIL', False))
        self.assertTrue((root / 'image').exists())
        self.assertNotIn(['private-geli-init'], calls)
        self.assertFalse(any('-d' in argv for argv in calls))

    def test_changed_inventory_never_claims_clean_even_after_known_device_release(self):
        value, calls, root = self.execute('inventory')
        self.assertEqual((value['status'], value['clean'], value['inventory_restored']), ('FAIL', False, False))
        self.assertFalse((root / 'image').exists())
        self.assertEqual(sum('-d' in argv for argv in calls), 1)

    def test_frozen_program_compiles_and_bounds_its_input_without_external_imports(self):
        source = control.administrator_geli_profile_control_source()
        compile(source, '<fixed-geli-control>', 'exec')
        self.assertLess(len(source.encode()), 128*1024)
        self.assertIn('sys.stdin.buffer.read(16385)', source)
        self.assertNotIn('from lurker_lab', source)
        self.assertNotIn('sys.path', source)


class GeliPrivateInputChecks(unittest.TestCase):
    def test_same_private_credential_uses_stdin_only_for_fixed_init_and_attach(self):
        credential = b'private-generated-credential-' + b'x'*16
        process = Mock(pid=123, returncode=0, stdin=Mock(closed=True))
        records = []
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(control, 'root_path', side_effect=lambda value, *args: Path(value)), \
             patch.object(control, 'save_record', side_effect=lambda path, value: records.append((str(path), value))), \
             patch('subprocess.Popen', return_value=process) as launch:
            for action in ('init', 'attach'):
                result = control.private_geli_operation(directory, 'md7', action, credential)
                self.assertEqual((result['exit'], result['stdin_closed'], result['output']), (0, True, 'discard'))
                self.assertEqual(process.communicate.call_args.kwargs, {'input': credential + b'\n', 'timeout': 60})
            self.assertEqual(launch.call_args_list[1].args[0], ['/sbin/geli', 'attach', '-j', '-', '/dev/md7'])
            self.assertEqual(launch.call_args_list[0].args[0], ['/sbin/geli', 'init', '-B', 'none', '-e', 'AES-XTS',
                             '-l', '256', '-s', '4096', '-i', '600000', '-J', '-', '/dev/md7'])
            for call in launch.call_args_list:
                self.assertEqual((call.kwargs['stdout'], call.kwargs['stderr']), (subprocess.DEVNULL, subprocess.DEVNULL))
                self.assertNotIn(credential.decode(), str(call))
        self.assertNotIn(credential.decode(), json.dumps(records))

    def test_timeout_or_birth_publication_failure_keeps_original_process_without_signals(self):
        for fault in ('timeout', 'journal'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                process = Mock(pid=123, poll=Mock(return_value=None))
                if fault == 'timeout':
                    process.communicate.side_effect = subprocess.TimeoutExpired('fixed-geli-attach', 60)
                def save(path, value):
                    if fault == 'journal' and path.name == 'attach-process.json':
                        raise OSError('fixed publication refusal')
                children = []
                with patch.object(control, 'root_path', side_effect=lambda value, *args: Path(value)), \
                     patch.object(control, 'save_record', side_effect=save), \
                     patch.object(control, '_probe_children', children, create=True), \
                     patch('subprocess.Popen', return_value=process), self.assertRaises((OSError, subprocess.TimeoutExpired)):
                    control.private_geli_operation(directory, 'md7', 'attach', b'x'*43)
                self.assertEqual(children, [process])
                process.kill.assert_not_called()
                process.terminate.assert_not_called()
                if fault == 'journal':
                    process.communicate.assert_not_called()

    def test_unknown_actions_units_or_non_generated_credentials_never_launch(self):
        with patch('subprocess.Popen') as launch:
            for unit, action, credential in [('md00', 'init', b'x'*43), ('md7', 'detach', b'x'*43),
                                             ('md7', 'attach', b'x'*31), ('md7', 'attach', b'x'*43 + b'\n'),
                                             ('md7', 'attach', 'x'*43), ('md7', 'attach', b'x'*129)]:
                with self.assertRaises(ValueError):
                    control.private_geli_operation('/unreached', unit, action, credential)
            launch.assert_not_called()
