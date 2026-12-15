"""Original MD and process reference refusal; no native mutation or product credit."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.freebsd import freebsd_storage_release as control


class FreeBSDStorageReleaseControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.image = self.root / 'image'
        descriptor = os.open(self.image, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.ftruncate(descriptor, 536870912)
            self.source = control.storage_source_record(os.fstat(descriptor))
        finally: os.close(descriptor)
        self.claim = {'lock': {'uid': os.getuid()}, 'source': self.source, 'image': str(self.image),
                      'source_parent': str(self.root), 'mountpoint': str(self.root / 'mnt')}
        self.owner = self.enterContext(patch.object(control, 'guard_owner', side_effect=lambda owner: owner))
        self.root_path = self.enterContext(patch.object(control, 'root_path', side_effect=lambda path: path))
        self.enterContext(patch('pathlib.Path.resolve', autospec=True, side_effect=lambda path, **kwargs: path))
        self.enterContext(patch('os.geteuid', return_value=0))
        self.enterContext(patch('platform.system', return_value='FreeBSD'))
        self.units = b''
        self.fstat = b'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n'
        self.backing = b''
        self.calls = []

    def query(self, argv):
        self.calls.append(argv)
        if argv == ['/sbin/mdconfig', '-l']: output = self.units
        elif argv == ['/sbin/geom', 'md', 'list', 'md7']: output = self.backing
        elif argv[:2] == ['/usr/bin/fstat', '-m']: output = self.fstat
        else: raise AssertionError('unexpected native command')
        return {'exit': 0, 'stdout': output, 'stderr': b''}

    def md(self, inode=None, *, readonly=False, size=536870912):
        return ('Geom name: md7\nProviders:\n1. Name: md7\nMediasize: ' + str(size) + '\nSectorsize: 512\n'
                'Mode: r0w0e0\ntype: vnode\naccess: ' + ('read-only' if readonly else 'read-write') + '\nlength: ' + str(size)
                + '\nident: MD-DEV' + str(self.source['device']) + '-INO' + str(self.source['inode'] if inode is None else inode)
                + '\nunit: 7\n').encode()

    def observe(self, claim=None, query=None):
        return control.freebsd_storage_unreferenced(self.claim if claim is None else claim, query or self.query)

    def test_two_empty_kernel_inventories_and_header_only_native_fstat_prove_release(self):
        self.assertEqual(self.observe(), {'kernel_mds': 0, 'process_references': 0, 'observed_md_units': 0, 'native_fstat_probes': 1})
        self.assertEqual(self.calls, [['/sbin/mdconfig', '-l'], ['/usr/bin/fstat', '-m', str(self.image), str(self.root),
                                      str(self.root / 'mnt')], ['/sbin/mdconfig', '-l']])

    def test_plain_release_requires_the_explicit_original_image_size(self):
        size = 1024**3
        os.truncate(self.image, size)
        claim = self.claim | {'source': control.storage_source_record(self.image.stat())}
        for wrong in (None, 536870912, size + 1):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                control.freebsd_storage_unreferenced(claim, self.query, image_bytes=wrong)
        self.assertEqual(self.calls, [])
        self.assertEqual(control.freebsd_storage_unreferenced(claim, self.query, image_bytes=size)['kernel_mds'], 0)

    def test_keyfile_release_requires_absence_of_the_original_native_session(self):
        registry = self.root / 'sessions'
        registry.mkdir(mode=0o700)
        record = registry / 'original.json'
        self.enterContext(patch('os.path.lexists', return_value=True))
        self.root_path.side_effect = lambda path, **options: registry if options.get('directory') else path
        claim = self.claim | {'profile_credential': 'keyfile'}
        record.write_text(json.dumps({'source': '/unrelated/image', 'mounted': {'target': '/unrelated/mnt'}}))
        self.assertEqual(self.observe(claim)['native_sessions'], 0)
        record.write_text(json.dumps({'source': '/unrelated/image', 'intended_mountpoint': claim['mountpoint']}))
        with self.assertRaisesRegex(ValueError, 'session still refers to the original fixture'):
            self.observe(claim)

    def test_original_backing_refuses_even_if_readonly_or_partial(self):
        self.units = b'md7\n'
        for text in (self.md(), self.md(readonly=True), self.md(size=1048576)):
            self.backing = text
            with self.assertRaises(ValueError): self.observe()
        self.assertFalse(any(argv[0] == '/usr/bin/fstat' for argv in self.calls))
        self.assertTrue(self.image.exists())

    def test_foreign_backing_is_observed_by_inode_and_never_detached(self):
        self.units = b'md7\n'
        self.backing = self.md(self.source['inode'] + 1)
        self.assertEqual(self.observe()['observed_md_units'], 1)
        self.assertEqual(self.calls.count(['/sbin/geom', 'md', 'list', 'md7']), 2)

    def test_any_open_mapped_or_cwd_reference_refuses_source_retirement(self):
        for fd in ('3', 'mmap', 'wd'):
            self.fstat = b'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n' + ('user process 123 ' + fd + ' fields\n').encode()
            with self.assertRaises(ValueError): self.observe()
        self.assertTrue(self.image.exists())

    def test_unknown_md_process_header_or_failed_native_command_never_proves_release(self):
        self.units = b'unknown\n'
        with self.assertRaises(ValueError): self.observe()
        self.units = b''
        for text in (b'', b'UNKNOWN\n', b'USER CMD PID FD NAME\nuser process invalid 3\n'):
            self.fstat = text
            with self.assertRaises(ValueError): self.observe()
        for value in ({'exit': 1, 'stdout': b'', 'stderr': b''}, {'exit': 0, 'stdout': b'', 'stderr': b'partial'},
                      {'exit': True, 'stdout': b'', 'stderr': b''}):
            with self.assertRaises(ValueError): self.observe(query=lambda argv: value)

    def test_replaced_source_and_wrong_claim_refuse_before_query(self):
        for claim in (self.claim | {'source': self.source | {'inode': self.source['inode'] + 1}},
                      self.claim | {'source': self.source | {'links': 2}}, self.claim | {'mountpoint': '/'},
                      self.claim | {'source_parent': '/different'}):
            with self.assertRaises(ValueError): self.observe(claim)
        self.assertEqual(self.calls, [])

    def test_changed_second_md_inventory_cannot_replace_the_original_empty_observation(self):
        def query(argv):
            if len(self.calls) == 2:
                self.units, self.backing = b'md7\n', self.md(self.source['inode'] + 1)
            return self.query(argv)
        with self.assertRaises(ValueError): self.observe(query=query)
        self.assertTrue(self.image.exists())
