import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites import bsd_veracrypt_filesystem as filesystem
from lurker_lab.suites.bsd_veracrypt_evidence import bsd_veracrypt_mount, native_session_listing, owned_native_session
from lurker_lab.suites.bsd_veracrypt_filesystem import administrator_openbsd_veracrypt_source


class BSDVeraCryptEvidenceTests(unittest.TestCase):
    def test_openbsd_superblock_probe_is_a_standalone_read_only_program(self):
        source = administrator_openbsd_veracrypt_source()
        compile(source, '<openbsd-veracrypt-superblock>', 'exec')
        self.assertIn('def observe_openbsd_veracrypt(', source)
        self.assertIn('os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW', source)
        self.assertNotIn('from lurker_lab', source)

    def test_openbsd_ffs1_probe_reads_the_mounted_vnode_partition(self):
        request = {'schema': 1, 'lock': {}, 'path': '/fixture/mount', 'source': '/dev/vnd12a'}
        mount = {'source': request['source'], 'filesystem': 'ffs', 'readonly': False, 'root': {'device': 123}}
        node = SimpleNamespace(st_mode=stat.S_IFBLK, st_uid=0, st_rdev=123)
        record = {'filesystem': 'ufs1', 'id': '12345678:12345678', 'superblock_offset': 8192}
        with (patch.object(filesystem, 'observe_openbsd_mount', return_value=mount) as observer,
              patch.object(filesystem.os, 'lstat', return_value=node),
              patch.object(filesystem, 'raw_ffs1_identity', return_value=record) as read):
            self.assertEqual(filesystem.observe_openbsd_veracrypt(request, filesystem='ufs1'), record)
            read.assert_called_once_with('vnd12', 123, provider='vnd')
            self.assertEqual(observer.call_count, 2)
        self.assertIn("OPENBSD_FILESYSTEM='ufs1'", administrator_openbsd_veracrypt_source('ufs1'))

    def test_the_installed_listing_must_add_the_original_source_and_target_only(self):
        old = native_session_listing(b'"/old image" mounted at "/old mount"\n')
        new = native_session_listing(b'"/old image" mounted at "/old mount"\n"/our image" mounted at "/our mount"\n')
        self.assertTrue(owned_native_session(old, new, '/our image', '/our mount'))
        self.assertFalse(owned_native_session(old, new, '/other image', '/our mount'))
        self.assertFalse(owned_native_session([], new, '/our image', '/our mount'))
        self.assertEqual(native_session_listing(b'No active native volumes.\n'), [])
        with self.assertRaises(ValueError):
            native_session_listing(b'Unknown output\n')

    def test_exact_assigned_native_filesystem_and_known_auxiliary_mount(self):
        root = {'source': '/dev/base', 'type': 'ufs', 'target': '/', 'flags': ['rw']}
        sister = {'source': '/dev/other', 'type': 'fusefs', 'target': '/other', 'flags': ['rw']}
        aux = {'source': 'fuse', 'type': 'fusefs', 'target': '/tmp/.veracrypt_aux_mnt-' + 'a' * 32, 'flags': ['rw']}
        before = {'valid': True, 'mounts': [root, sister]}
        routes = [('FreeBSD', 'ufs', '/dev/md1', [aux]), ('OpenBSD', 'ffs', '/dev/vnd12a', [aux]),
                  ('DragonFly', 'hammer2', '/dev/mapper/lurker_vc_12_3_4@DATA', [])]
        for system, filesystem, source, extra in routes:
            with self.subTest(system=system):
                row = {'source': source, 'type': filesystem, 'target': '/tmp/owned/mnt', 'flags': ['rw']}
                after = {'valid': True, 'mounts': [root, *extra, sister, row]}
                self.assertEqual(bsd_veracrypt_mount(system, before, after, row['target']),
                                 {'source': source, 'mountpoint': row['target'], 'filesystem': filesystem})
                for invalid in ([root, row], [root, sister, row | {'source': '/dev/foreign'}],
                                [root, sister, row | {'flags': ['read-only']}],
                                [root, sister, row, aux | {'target': '/unrelated'}]):
                    with self.assertRaises(ValueError):
                        bsd_veracrypt_mount(system, before, {'valid': True, 'mounts': invalid}, row['target'])

    def test_fat32_requires_the_dragonfly_exchange_mount(self):
        before = {'valid': True, 'mounts': []}
        source, target = '/dev/mapper/lurker_vc_12_3_4', '/tmp/owned/mnt'
        row = {'source': source, 'type': 'msdos', 'target': target, 'flags': ['rw']}
        after = {'valid': True, 'mounts': [row]}
        self.assertEqual(bsd_veracrypt_mount('DragonFly', before, after, target, fat32=True),
                         {'source': source, 'mountpoint': target, 'filesystem': 'msdos'})
        with self.assertRaises(ValueError):
            bsd_veracrypt_mount('DragonFly', before, after, target)
        with self.assertRaises(ValueError):
            bsd_veracrypt_mount('FreeBSD', before, after, target, fat32=True)
