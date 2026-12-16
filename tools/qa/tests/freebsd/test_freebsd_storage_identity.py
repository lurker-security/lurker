"""Read-only FreeBSD chain admission controls with no native device changes."""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.freebsd import freebsd_storage_identity as control


class FreeBSDStorageChainControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.target = self.root / 'mnt'
        self.target.mkdir(mode=0o700)
        self.image = self.root / 'image'
        descriptor = os.open(self.image, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.ftruncate(descriptor, 536870912)
            self.expected = control.storage_source_record(os.fstat(descriptor))
        finally:
            os.close(descriptor)
        words = (0x6b18db9c, 0x12b32089)
        fsid = b''.join(word.to_bytes(4, sys.byteorder) for word in words).hex()
        self.mounted = {'schema': 1, 'system': 'FreeBSD', 'namespace': None, 'mount_id': 'fsid:' + fsid,
                        'fsid_authority': 'descriptor', 'source': '/dev/md7.eli', 'mountpoint': str(self.target),
                        'filesystem': 'ufs', 'readonly': False, 'root': control.mount_root_metadata(self.target.stat())}
        self.owner = {'uid': os.getuid(), 'boot': 'original-boot'}
        self.request = {'schema': 1, 'lock': self.owner, 'image': str(self.image), 'expected_image': self.expected,
                        'md': 'md7', 'mountpoint': str(self.target), 'expected_mount': self.mounted}
        self.text = {
            'mount': ('/dev/root / ufs rw 1 1\n/dev/md7.eli ' + str(self.target) + ' ufs rw,nosuid 0 0\n').encode(),
            'md': ('Geom name: md7\nProviders:\n1. Name: md7\nMediasize: 536870912\nSectorsize: 512\nMode: r1w1e1\n'
                   'type: vnode\naccess: read-write\nlength: 536870912\nident: MD-DEV' + str(self.expected['device'])
                   + '-INO' + str(self.expected['inode']) + '\nunit: 7\n').encode(),
            'eli': (b'Geom name: md7.eli\nState: ACTIVE\nEncryptionAlgorithm: AES-XTS\nKeyLength: 256\nCrypto: software\n'
                    b'Version: 7\nUsedKey: 0\nFlags: AUTORESIZE\nKeysAllocated: 1\nKeysTotal: 1\nProviders:\n'
                    b'1. Name: md7.eli\nMediasize: 536866816\nSectorsize: 4096\nMode: r1w1e1\nConsumers:\n'
                    b'1. Name: md7\nMediasize: 536870912\nSectorsize: 512\nMode: r2w2e2\n'),
            'ufs2': (b'magic\t19540119 (UFS2)\nsuperblock location\t65536\tid\t[ 6b18db9c 12b32089 ]\n'
                     b'ncg\t4\tsize\t131071\tblocks\t126886\nbsize\t32768\tshift\t15\tmask\t0xffff8000\n'
                     b'fsize\t4096\tshift\t12\tmask\t0xfffff000\nfrag\t8\tshift\t3\tfsbtodb\t3\n')}
        self.calls = []
        self.enterContext(patch('platform.system', return_value='FreeBSD'))
        self.enterContext(patch('os.geteuid', return_value=0))
        self.enterContext(patch.object(control, 'guard_owner', return_value=self.owner))
        self.enterContext(patch.object(control, 'root_path', side_effect=lambda path: path))
        self.enterContext(patch('pathlib.Path.resolve', autospec=True, side_effect=lambda path, **kwargs: path))
        self.profile = self.enterContext(patch.object(control, 'read_geli_smoke_profile', return_value={'fixed': 'profile'}))
        original = os.lstat
        def lstat(path, **kwargs):
            if str(path) in {'/dev/md7', '/dev/md7.eli'}:
                device = self.mounted['root']['device'] if str(path).endswith('.eli') else 123
                return SimpleNamespace(st_mode=stat.S_IFCHR | 0o660, st_uid=0, st_rdev=device,
                                       st_dev=2, st_ino=456 + (str(path).endswith('.eli')))
            return original(path, **kwargs)
        self.nodes = self.enterContext(patch('os.lstat', side_effect=lstat))

    def query(self, argv):
        self.calls.append(argv)
        if argv == ['/sbin/mount', '-p']: key = 'mount'
        elif argv == ['/sbin/geom', 'md', 'list', 'md7']: key = 'md'
        elif argv == ['/sbin/geom', 'eli', 'list', 'md7.eli']: key = 'eli'
        elif argv == ['/sbin/dumpfs', '-s', '/dev/md7.eli']: key = 'ufs2'
        else: raise AssertionError('unexpected native command')
        return {'exit': 0, 'stdout': self.text[key], 'stderr': b''}

    def observe(self, request=None, query=None):
        return control.observe_freebsd_storage(self.request if request is None else request, query or self.query)

    def test_two_read_only_observations_bind_the_complete_original_chain(self):
        value = self.observe()
        self.assertEqual((value['source'], value['mount'], value['profile']), (self.expected, self.mounted, {'fixed': 'profile'}))
        self.assertEqual(value['md']['source_inode'], self.expected['inode'])
        self.assertEqual(value['geli']['consumer'], value['md']['unit'])
        self.assertEqual(value['ufs2']['mount_id'], value['mount']['mount_id'])
        self.assertEqual(len(self.calls), 8)
        self.assertEqual(self.calls[:4], self.calls[4:])
        self.assertEqual(value['geli_node']['rdevice'], value['mount']['root']['device'])

    def test_ufs1_requires_its_original_geli_provider_and_descriptor_fsid(self):
        with self.assertRaises(ValueError):
            control.observe_freebsd_storage(self.request, self.query, filesystem='ufs1')
        self.text['ufs2'] = self.text['ufs2'].replace(b'19540119 (UFS2)', b'11954 (UFS1)\ttime\tThu Dec 10 22:04:43 2026')
        self.text['ufs2'] = self.text['ufs2'].replace(b'superblock location\t65536\tid', b'id')
        value = control.observe_freebsd_storage(self.request, self.query, filesystem='ufs1')
        self.assertEqual(value['ufs1']['mount_id'], self.mounted['mount_id'])
        self.assertEqual(value['ufs1']['bytes'], value['geli']['bytes'])
        self.assertNotIn('ufs2', value)
        with self.assertRaises(ValueError):
            self.observe()

    def test_ntfs_is_read_from_the_exact_geli_provider_at_its_native_sector_size(self):
        self.mounted['filesystem'] = 'fusefs'
        self.text['mount'] = self.text['mount'].replace(b'ufs rw,nosuid', b'fusefs rw,nosuid')
        facts = {'filesystem': 'ntfs', 'filesystem_id': '1234567890abcdef', 'sector_bytes': 4096}
        with patch.object(control, 'read_freebsd_fuse_filesystem', return_value=facts) as read:
            observed = control.observe_freebsd_storage(self.request, self.query, filesystem='ntfs')
            self.assertEqual(observed['ntfs'], facts)
            self.assertEqual(observed['geli']['consumer'], 'md7')
            self.assertEqual(read.call_count, 2)
            read.assert_called_with('/dev/md7.eli', 'ntfs', 536866816, 4096)
            self.assertEqual(len(self.calls), 6)
            read.side_effect = ValueError('invalid NTFS boot sector')
            with self.assertRaisesRegex(ValueError, 'invalid NTFS boot sector'):
                control.observe_freebsd_storage(self.request, self.query, filesystem='ntfs')
            self.assertEqual(read.call_count, 3)

    def test_different_character_device_cannot_borrow_a_matching_mount_name_and_fsid(self):
        original = self.nodes.side_effect
        def changed(path, **kwargs):
            value = original(path, **kwargs)
            if str(path) == '/dev/md7.eli': value.st_rdev += 1
            return value
        self.nodes.side_effect = changed
        with self.assertRaises(ValueError): self.observe()

    def test_ext4_uses_the_geli_provider_and_a_native_ext2fs_mount(self):
        self.mounted['filesystem'] = 'ext2fs'
        self.text['mount'] = self.text['mount'].replace(b'ufs rw,nosuid', b'ext2fs rw,nosuid')
        facts = {'filesystem': 'ext4', 'filesystem_bytes': 536866816, 'block_bytes': 4096,
                 'has_journal': True, 'filesystem_id': 'fed01234-0000-4000-8000-0123456789ab'}
        with patch.object(control, 'read_freebsd_ext4_filesystem', return_value=facts) as read:
            chain = control.observe_freebsd_storage(self.request, self.query, filesystem='ext4')
            self.assertEqual(chain['ext4'], facts)
            self.assertEqual(read.call_count, 2)
            read.assert_called_with('/dev/md7.eli', 536866816, 4096)
            self.assertNotIn(['/sbin/dumpfs', '-s', '/dev/md7.eli'], self.calls)
            self.text['mount'] = self.text['mount'].replace(b'ext2fs rw,nosuid', b'ext2fs ro,nosuid')
            with self.assertRaisesRegex(ValueError, 'native writable flags changed'):
                control.observe_freebsd_storage(self.request, self.query, filesystem='ext4')

    def test_hammer2_uses_the_geli_provider_and_its_data_mount(self):
        self.mounted.update(filesystem='hammer2', source='/dev/md7.eli@DATA')
        self.text['mount'] = (self.text['mount'].replace(b'/dev/md7.eli ', b'/dev/md7.eli@DATA ')
                              .replace(b'ufs rw,nosuid', b'hammer2 rw,nosuid'))
        facts = {'filesystem': 'hammer2', 'provider_bytes': 536866816,
                 'filesystem_id': 'fed01234-0000-4000-8000-0123456789ab',
                 'cluster_uuid': 'fe000000-0000-4000-8000-0123456789ab'}
        with patch.object(control, 'read_freebsd_hammer2_filesystem', return_value=facts) as read:
            chain = control.observe_freebsd_storage(self.request, self.query, filesystem='hammer2')
            self.assertEqual((chain['hammer2'], chain['geli']['path']), (facts, '/dev/md7.eli'))
            self.assertEqual(read.call_count, 2)
            self.assertEqual(read.call_args.args[:3], ('/dev/md7.eli', str(self.target), 536866816))
            self.text['mount'] = self.text['mount'].replace(b'@DATA', b'@BOOT')
            with self.assertRaisesRegex(ValueError, 'native writable flags changed'):
                control.observe_freebsd_storage(self.request, self.query, filesystem='hammer2')

    def test_foreign_md_backing_geli_consumer_and_ufs_id_are_refused(self):
        for key, before, after in [('md', b'-INO' + str(self.expected['inode']).encode(), b'-INO999999999'),
                                   ('eli', b'1. Name: md7\n', b'1. Name: md8\n'),
                                   ('ufs2', b'6b18db9c', b'6b18db9d')]:
            original = self.text[key]
            self.text[key] = original.replace(before, after)
            with self.subTest(key=key), self.assertRaises(ValueError): self.observe()
            self.text[key] = original

    def test_missing_duplicate_foreign_and_readonly_mount_rows_are_refused(self):
        original = self.text['mount']
        for value in (original.splitlines()[0] + b'\n', original + original.splitlines()[1] + b'\n',
                      original.replace(b'md7.eli', b'md8.eli'), original.replace(b'rw,nosuid', b'ro,nosuid')):
            self.text['mount'] = value
            with self.assertRaises(ValueError): self.observe()

    def test_failed_or_noisy_native_query_never_proves_a_chain(self):
        for value in ({'exit': 1, 'stdout': b'', 'stderr': b''}, {'exit': 0, 'stdout': b'', 'stderr': b'warning'},
                      {'exit': True, 'stdout': b'', 'stderr': b''}, {'exit': 0, 'stdout': b'x'*(1024**2+1), 'stderr': b''}):
            with self.assertRaises(ValueError): self.observe(query=lambda argv: value)

    def test_changed_second_observation_and_changed_source_profile_are_refused(self):
        def query(argv):
            if len(self.calls) == 4:
                self.text['ufs2'] = self.text['ufs2'].replace(b'6b18db9c', b'6b18db9d')
            return self.query(argv)
        with self.assertRaises(ValueError): self.observe(query=query)
        self.calls.clear()
        self.profile.side_effect = [{'fixed': 'profile'}, {'changed': 'profile'}]
        # Restore the UFS ID so this refusal tests profile stability.
        self.text['ufs2'] = self.text['ufs2'].replace(b'6b18db9d', b'6b18db9c')
        with self.assertRaises(ValueError): self.observe()

    def test_wrong_request_mount_or_source_metadata_refuses_before_native_queries(self):
        requests = [self.request | {'schema': True}, self.request | {'extra': 1}, self.request | {'md': 'md00'},
                    self.request | {'image': '/dev/md7'}, self.request | {'mountpoint': '/'},
                    self.request | {'expected_image': self.expected | {'links': 2}},
                    self.request | {'expected_mount': self.mounted | {'readonly': True}},
                    self.request | {'expected_mount': self.mounted | {'fsid_authority': 'administrator'}},
                    self.request | {'expected_mount': self.mounted | {'root': self.mounted['root'] | {'mode': 0o40755}}}]
        for request in requests:
            with self.subTest(request=request), self.assertRaises(ValueError): self.observe(request)
        self.assertEqual(self.calls, [])


class FreeBSDStorageProgramControls(unittest.TestCase):
    def test_frozen_program_compiles_and_rejects_bad_packets_without_package_imports(self):
        source = control.administrator_freebsd_storage_source()
        compile(source, '<freebsd-storage-observer>', 'exec')
        self.assertLess(len(source.encode()), 128*1024)
        for forbidden in ('from lurker_lab', 'import lurker_lab', 'O_RDWR', 'O_WRONLY', "'newfs'", "'detach'"):
            self.assertNotIn(forbidden, source)
        with tempfile.TemporaryDirectory() as directory:
            for packet in (b'{}', b'{"schema":1,"schema":1}', b'x'*32769):
                value = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', source], input=packet,
                                       capture_output=True, cwd=directory)
                self.assertEqual((value.returncode, value.stderr), (1, b''))
                self.assertEqual(json.loads(value.stdout)['state'], 'refused')
            self.assertEqual(list(Path(directory).iterdir()), [])
