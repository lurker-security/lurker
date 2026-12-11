import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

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

    def test_dragonfly_alternate_filesystems_require_their_exact_mapper(self):
        before = {'valid': True, 'mounts': []}
        source, target = '/dev/mapper/lurker_vc_12_3_4', '/tmp/owned/mnt'
        for option, native in (('fat32', 'msdos'), ('ufs1', 'ufs')):
            row = {'source': source, 'type': native, 'target': target, 'flags': ['rw']}
            after = {'valid': True, 'mounts': [row]}
            with self.subTest(option=option):
                self.assertEqual(bsd_veracrypt_mount('DragonFly', before, after, target, dragonfly_filesystem=option),
                                 {'source': source, 'mountpoint': target, 'filesystem': native})
                with self.assertRaises(ValueError):
                    bsd_veracrypt_mount('DragonFly', before, after, target)
                with self.assertRaises(ValueError):
                    bsd_veracrypt_mount('FreeBSD', before, after, target, dragonfly_filesystem=option)

    def test_freebsd_zfs_requires_a_new_private_native_dataset(self):
        before = {'valid': True, 'mounts': []}
        target = '/tmp/lurker-v01-12345678/mnt'
        pool = 'lurker_123_1796970000000000000_0'
        row = {'source': pool, 'type': 'zfs', 'target': target, 'flags': ['rw']}
        after = {'valid': True, 'mounts': [row]}
        self.assertEqual(bsd_veracrypt_mount('FreeBSD', before, after, target, freebsd_filesystem='zfs'),
                         {'source': pool, 'mountpoint': target, 'filesystem': 'zfs'})
        for source in ('zroot', '/dev/md7', pool + '/child'):
            changed = {'valid': True, 'mounts': [row | {'source': source}]}
            with self.subTest(source=source), self.assertRaises(ValueError):
                bsd_veracrypt_mount('FreeBSD', before, changed, target, freebsd_filesystem='zfs')

    def test_dragonfly_fuse_volume_requires_the_pinned_label_and_extent(self):
        target = '/tmp/lurker-v01-12345678/mnt'
        mapper = '/dev/mapper/lurker_vc_12_3_4'
        source = '/var/run/lurker-bsd/fuse-lurker_vc_12_3_4'
        request = {'schema': 1, 'lock': {}, 'path': target, 'source': source, 'action': 'mounted',
                   'source_bytes': 512 * 1024**2}
        before = {'valid': True, 'mounts': []}
        row = {'source': source, 'type': 'fuse', 'target': target, 'flags': ['rw']}
        volume = {'filesystem': 'ext4', 'filesystem_id': 'extent-fixed'}
        payload = request['source_bytes'] - 2 * filesystem.VERACRYPT_HEADER_REGION
        with (patch.object(filesystem, 'guard_owner', return_value={'host_id': 'dragonflybsd'}),
              patch.object(filesystem, 'observe_dragonfly_veracrypt_mount', return_value={'source': source}),
              patch.object(filesystem, 'dragonfly_mapper_node', return_value={'rdev': 1}),
              patch.object(filesystem, 'dragonfly_disk_output', return_value=f'0 {payload // 512} crypt\n') as status,
              patch.object(filesystem, 'dragonfly_encrypted_fuse_identity', return_value=volume) as read):
            self.assertEqual(filesystem.observe_dragonfly_veracrypt_fuse(request, 'ext4'), volume)
            status.assert_called_once_with('/sbin/dmsetup', 'status', 'lurker_vc_12_3_4')
            read.assert_called_once_with(mapper, 'ext4', payload)
            status.return_value = '0 100 crypt\n'
            with self.assertRaisesRegex(ValueError, 'mapper extent'):
                filesystem.observe_dragonfly_veracrypt_fuse(request, 'ext4')
        for kind in ('ext4', 'exfat', 'ntfs'):
            mounted = bsd_veracrypt_mount('DragonFly', before, {'valid': True, 'mounts': [row]}, target,
                                          dragonfly_filesystem=kind)
            self.assertEqual(mounted, {'source': source, 'mountpoint': target, 'filesystem': 'fuse'})
            with self.assertRaises(ValueError):
                bsd_veracrypt_mount('DragonFly', before, {'valid': True, 'mounts': [row | {'source': '/dev/fuse'}]},
                                    target, dragonfly_filesystem=kind)
            program = filesystem.administrator_dragonfly_veracrypt_fuse_source(kind)
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program], input=b'{}',
                                    capture_output=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b'requires the original mount and source extent', result.stdout)

    def test_dragonfly_fuse_release_requires_both_mapper_and_label_absent(self):
        source = '/var/run/lurker-bsd/fuse-lurker_vc_12_3_4'
        request = {'schema': 1, 'lock': {}, 'path': '/tmp/lurker-v01-12345678/mnt', 'source': source,
                   'action': 'released', 'source_bytes': 512 * 1024**2}
        with (patch.object(filesystem, 'guard_owner', return_value={'host_id': 'dragonflybsd'}),
              patch.object(filesystem.os.path, 'lexists', side_effect=lambda path: path == source) as exists):
            self.assertEqual(filesystem.observe_dragonfly_veracrypt_fuse(request, 'ntfs'), {'released': False})
            exists.side_effect = None
            exists.return_value = False
            self.assertEqual(filesystem.observe_dragonfly_veracrypt_fuse(request, 'ntfs'), {'released': True})

    def test_freebsd_alternate_formats_require_their_original_native_fuse_provider(self):
        before = {'valid': True, 'mounts': []}
        target, source = '/tmp/lurker-v01-12345678/mnt', '/dev/md2'
        row = {'source': source, 'target': target, 'type': 'fusefs', 'flags': ['rw']}
        after = {'valid': True, 'mounts': [row]}
        for option in ('exfat', 'ntfs'):
            with self.subTest(option=option):
                self.assertEqual(bsd_veracrypt_mount('FreeBSD', before, after, target, freebsd_filesystem=option),
                                 {'source': source, 'mountpoint': target, 'filesystem': 'fusefs'})
                with self.assertRaises(ValueError):
                    bsd_veracrypt_mount('FreeBSD', before, after, target)
                with self.assertRaises(ValueError):
                    bsd_veracrypt_mount('DragonFly', before, after, target, freebsd_filesystem=option)

    def test_freebsd_hammer2_requires_the_md_data_suffix(self):
        before = {'valid': True, 'mounts': []}
        target, source = '/tmp/lurker-v01-12345678/mnt', '/dev/md2@DATA'
        row = {'source': source, 'target': target, 'type': 'hammer2', 'flags': ['rw']}
        self.assertEqual(bsd_veracrypt_mount('FreeBSD', before, {'valid': True, 'mounts': [row]}, target,
                                             freebsd_filesystem='hammer2')['source'], source)
        for wrong in ('/dev/md2', '/dev/md2@BOOT', '/dev/md2.eli@DATA'):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                bsd_veracrypt_mount('FreeBSD', before, {'valid': True, 'mounts': [row | {'source': wrong}]}, target,
                                    freebsd_filesystem='hammer2')

    def test_dragonfly_ufs1_reads_the_verified_provider_extent(self):
        mapper = '/dev/mapper/lurker_vc_12_3_4'
        for size in (512 * 1024**2, 1071627776):
            payload = size - 2 * 128 * 1024
            native = Mock(side_effect=[f'0 {payload // 512} crypt\n'.encode(), b'superblock'])
            lifecycle = SimpleNamespace(identity=SimpleNamespace(system='DragonFly'), sudo=['sudo'], native=native,
                                        original={'length_bytes': size} if size > 512 * 1024**2 else {},
                                        image_bytes=512 * 1024**2)
            volume = {'source': mapper, 'filesystem': 'ufs'}
            record = {'filesystem': 'ufs1', 'mount_id': 'fsid:1234567890abcdef'}
            with self.subTest(size=size), patch.object(filesystem, 'dragonfly_ufs1_identity', return_value=record) as parse:
                self.assertEqual(filesystem.native_veracrypt_filesystem(lifecycle, 'fs', volume, filesystem='ufs1'), record)
                parse.assert_called_once_with('superblock', payload)
                native.assert_called_with('fs', ['sudo', '/sbin/dumpfs', mapper])
                native.side_effect = [b'0 100 crypt\n']
                with self.assertRaisesRegex(ValueError, 'mapper extent'):
                    filesystem.native_veracrypt_filesystem(lifecycle, 'fs', volume, filesystem='ufs1')
