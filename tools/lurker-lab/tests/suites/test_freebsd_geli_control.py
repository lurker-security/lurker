"""Fixture controller refusal paths with no native device commands."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites import freebsd_geli_control as control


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
            directory = journal / label
            directory.mkdir()
            stdout, stderr = directory / 'stdout', directory / 'stderr'
            stdout.write_bytes(out)
            stderr.write_bytes(b'')
            return {'exit': code, 'stdout': {'path': str(stdout)}, 'stderr': {'path': str(stderr)}}
        children = []
        def initialize(*args):
            calls.append(['private-geli-init'])
            if fault == 'pending-init':
                children.append(Mock(poll=Mock(return_value=None)))
                raise RuntimeError('fixed simulated pending native initializer')
            return {'exit': 1 if fault == 'init-refused' else 0, 'stdin_closed': True, 'output': 'discard'}
        def save(path, value):
            Path(path).write_text(json.dumps(value))
        with patch.object(control, 'guard_owner', return_value=owner), \
             patch.object(control, 'root_directory', return_value=base), \
             patch.object(control, 'root_path', side_effect=lambda value, *args: Path(value)), \
             patch('pathlib.Path.resolve', autospec=True, side_effect=lambda path, **kwargs: path), \
             patch('platform.system', return_value='FreeBSD'), \
             patch.object(control, 'native_query', side_effect=query), \
             patch.object(control, 'private_geli_init', side_effect=initialize), \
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
