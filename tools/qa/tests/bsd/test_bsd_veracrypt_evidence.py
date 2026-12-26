import os
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.bsd import bsd_veracrypt_filesystem as filesystem
from lurker_lab.suites.bsd.bsd_veracrypt_evidence import (bsd_veracrypt_mount, case_sessions, native_session_listing,
                                                         owned_native_session, session_result)
from lurker_lab.suites.bsd.bsd_veracrypt_filesystem import administrator_openbsd_veracrypt_source
from lurker_lab.suites.openbsd.openbsd_mount import create_openbsd_reboot_mountpoint
from lurker_lab.suites.storage.veracrypt_listing import veracrypt_listing


class BSDVeraCryptEvidenceTests(unittest.TestCase):
    def test_the_case_and_cleanup_query_only_the_assigned_source(self):
        case = Mock(retained=[])
        with tempfile.NamedTemporaryFile() as log:
            log.write(b'lurker: Target is untracked.\n')
            log.flush()
            for cleanup, operation in ((False, case.operation), (True, case.cleanup_operation)):
                operation.return_value = dict(exit=1, status='completed', log=log.name)
                self.assertEqual(case_sessions(case, 'before', '/cli', '/image', {}, cleanup=cleanup), [])
                self.assertEqual(operation.call_args.args[1],
                                 ['/cli', 'session', 'status', '/image', '--json', '--color=never'])

    def test_only_a_status_for_the_exact_source_can_prove_the_session(self):
        row = b'{"state":"Mounted","source_path":"/our image","mountpoint":"/our mount"}'
        self.assertEqual(session_result('/our image', 0, row)[0]['mountpoint'], '/our mount')
        refusal = b'lurker: Target is untracked.\n'
        self.assertEqual(session_result('/our image', 1, refusal), [])
        for code, data in [(0, row.replace(b'/our image', b'/other')), (0, b'[' + row + b']'),
                           (0, refusal), (1, b'Other error'), (2, refusal)]:
            with self.subTest(code=code, output=data), self.assertRaises(ValueError):
                session_result('/our image', code, data)

    def test_wrong_openbsd_session_path_fails_but_can_prove_the_original_close(self):
        from pathlib import Path
        from lurker_lab.suites.bsd.bsd_veracrypt_lifecycle import BSDVeraCryptLifecycle, bsd_veracrypt_lifecycle_recipe

        life = BSDVeraCryptLifecycle.__new__(BSDVeraCryptLifecycle)
        life.case = Mock(recipe=bsd_veracrypt_lifecycle_recipe("openbsd", filesystem="ntfs"))
        life.openbsd_filesystem = "ntfs"
        life.volume, life.baseline, life.owner = None, [], {}
        life.source, life.mountpoint = Path("/job/image"), "/tmp/point"
        life.binary, life.sudo, life.admin = "/cli", ["sudo"], "/python"
        life.original = {"bytes": 512 * 1024**2}
        life.mounted_session = Mock(side_effect=lambda *a, **kw: (
            dict(mountpoint=life.mountpoint, auxiliary="/tmp/aux"), [(str(life.source), "/tmp/aux")]))
        life.engine_volume = Mock(return_value=dict(device="/dev/vnd1c", auxiliary="/tmp/aux"))
        life.native = Mock(return_value=b'{"mount_id":"one"}')
        with self.assertRaisesRegex(ValueError, "auxiliary mount"):
            life.observe("write-mounted")
        life.case.add_evidence.assert_called_once()
        self.assertEqual(life.volume["reported_mountpoint"], "/tmp/aux")
        self.assertEqual(life.observe("cleanup-owned", cleanup=True), life.volume)
        self.assertEqual(life.close_argv(), ["sudo", "/cli", "close", "--method", "veracrypt", str(life.source)])
        life.native.return_value = b'{"mount_id":"other"}'
        self.assertNotEqual(life.observe("cleanup-owned", cleanup=True), life.volume)
        life.engine_volume.return_value["auxiliary"] = "/tmp/other"
        with self.assertRaisesRegex(ValueError, "auxiliary provider"):
            life.observe("cleanup-owned", cleanup=True)
        life.mounted_session.side_effect = None
        life.mounted_session.return_value = dict(auxiliary="/tmp/aux"), [("/other", "/tmp/aux")]
        with self.assertRaisesRegex(ValueError, "different VeraCrypt"):
            life.observe("cleanup-owned", cleanup=True)

    def test_openbsd_reboot_superblock_probe_requires_the_private_persistent_mountpoint(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        uid = os.getuid()
        with (patch('lurker_lab.suites.openbsd.openbsd_mount.TEST_ROOT', home),
              patch.object(filesystem, 'observe_openbsd_mount', side_effect=RuntimeError('mount observer reached'))):
            point = create_openbsd_reboot_mountpoint(uid)
            request = {'schema': 1, 'lock': {'uid': uid}, 'path': str(point), 'source': '/dev/vnd12a'}
            with self.assertRaisesRegex(RuntimeError, 'mount observer reached'):
                filesystem.observe_openbsd_veracrypt(request, allow_confirmed_reboot=True)
            for changes in ({'path': '/var/tmp/lurker-v10-12345678/mnt'}, {'lock': {}}):
                with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, 'original VeraCrypt'):
                    filesystem.observe_openbsd_veracrypt(request | changes, allow_confirmed_reboot=True)
        compile(administrator_openbsd_veracrypt_source(allow_confirmed_reboot=True),
                '<openbsd-veracrypt-reboot-superblock>', 'exec')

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
        old = native_session_listing(b'[{"state":"Mounted","source_path":"/old image","mountpoint":"/old mount"}]')
        new = native_session_listing(b'[{"state":"Mounted","source_path":"/old image","mountpoint":"/old mount"},'
                                     b'{"state":"Mounted","source_path":"/our image","mountpoint":"/our mount"}]')
        self.assertTrue(owned_native_session(old, new, '/our image', '/our mount'))
        self.assertFalse(owned_native_session(old, new, '/other image', '/our mount'))
        self.assertFalse(owned_native_session([], new, '/our image', '/our mount'))
        self.assertEqual(native_session_listing(b'[]'), [])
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

    def test_openbsd_exchange_mount_requires_the_same_auxiliary_generation_as_the_engine(self):
        target = '/srv/build/lurker/workspace/test/lurker-v01-12345678/mnt'
        auxiliary = '/tmp/.veracrypt_aux_mnt-' + 'a' * 32
        before = {'valid': True, 'mounts': []}
        row = {'source': 'fusefs', 'target': target, 'type': 'fuse', 'flags': ['rw']}
        aux = row | {'target': auxiliary}
        listing = f'Slot: 1\nVolume: /private/image\nVirtual Device: /dev/vnd12c\nLurker Auxiliary Directory: {auxiliary}\n'
        [engine] = veracrypt_listing(0, listing.encode(), include_auxiliary=True)
        self.assertEqual(engine, {'source': '/private/image', 'device': '/dev/vnd12c', 'auxiliary': auxiliary})
        with self.assertRaisesRegex(ValueError, 'repeated native field'):
            veracrypt_listing(0, (listing + listing.splitlines()[-1]).encode(), include_auxiliary=True)
        for option in ('ntfs', 'exfat'):
            result = bsd_veracrypt_mount('OpenBSD', before, {'valid': True, 'mounts': [row, aux]}, target,
                                         openbsd_filesystem=option)
            self.assertEqual(result, {'source': 'fusefs', 'filesystem': 'fuse', 'mountpoint': target,
                                      'auxiliary': engine['auxiliary']})
            for extras in ([], [aux | {'target': '/tmp/.veracrypt_aux_mnt12'}], [aux, aux]):
                with self.assertRaises(ValueError):
                    bsd_veracrypt_mount('OpenBSD', before, {'valid': True, 'mounts': [row, *extras]}, target,
                                        openbsd_filesystem=option)

    def test_openbsd_exchange_vnode_must_cover_the_auxiliary_volume(self):
        auxiliary = '/tmp/.veracrypt_aux_mnt-' + 'a' * 32
        request = {'schema': 1, 'lock': {'uid': 123}, 'path': '/srv/build/lurker/workspace/test/lurker-v01-12345678/mnt', 'provider': '/dev/vnd12a',
                   'auxiliary': auxiliary, 'source_bytes': 512 * 1024**2, 'gid': 124}
        length = request['source_bytes'] - 2 * filesystem.VERACRYPT_HEADER_REGION
        target = {'filesystem': 'fuse', 'source': 'fusefs', 'readonly': False, 'fsid': '2000', 'root': {'uid': 123}}
        backing = target | {'fsid': '1000', 'root': {'uid': 0}}
        inode = SimpleNamespace(st_size=length, st_mode=stat.S_IFREG, st_dev=777, st_ino=888)
        vnode = {'source_device': 777, 'source_inode': 888}
        facts = {'filesystem': {'filesystem': 'ntfs'}, 'writer_pid': 13}
        with (patch.object(filesystem, 'observe_openbsd_mount', side_effect=lambda r: backing if r['path'] == auxiliary else target),
              patch.object(filesystem, 'open_mount_directory', return_value=31),
              patch.object(filesystem, 'mount_root_metadata', return_value=backing['root']),
              patch.object(filesystem.os, 'fstat'), patch.object(filesystem.os, 'close') as close,
              patch.object(filesystem.os, 'stat', return_value=inode) as read,
              patch.object(filesystem, 'vnode_backing_identity', return_value=vnode) as match,
              patch.object(filesystem, 'openbsd_exchange_filesystem', return_value=facts) as inspect):
            record = filesystem.observe_openbsd_veracrypt_provider(request, 'ntfs')
            self.assertEqual(record, facts | {'vnode': vnode, 'mount_id': 'fsid:2000', 'auxiliary_fsid': '1000'})
            read.assert_called_with('volume', dir_fd=31, follow_symlinks=False)
            self.assertEqual(inspect.call_args.args[:-1], ('ntfs', '/dev/vnd12a', request['path'], 123, 124, length))
            close.assert_called_once_with(31)
            match.return_value = vnode | {'source_inode': 111}
            inspect.reset_mock()
            with self.assertRaisesRegex(ValueError, 'original auxiliary volume'):
                filesystem.observe_openbsd_veracrypt_provider(request, 'ntfs')
            inspect.assert_not_called()
        for kind in ('ntfs', 'exfat'):
            program = filesystem.administrator_openbsd_veracrypt_provider_source(kind)
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program], input=b'{}',
                                    capture_output=True, timeout=5, check=False)
            self.assertEqual((result.returncode, result.stderr), (1, b''))

    def test_openbsd_ffs_provider_uses_its_auxiliary_and_original_block_node(self):
        auxiliary = '/tmp/.veracrypt_aux_mnt-' + 'a' * 32
        request = {'schema': 1, 'lock': {'uid': 123}, 'path': '/srv/build/lurker/workspace/test/lurker-v01-12345678/mnt', 'provider': '/dev/vnd12a',
                   'auxiliary': auxiliary, 'source_bytes': 512 * 1024**2, 'gid': 124}
        mounted = {'filesystem': 'ffs', 'source': '/dev/vnd12a', 'readonly': False, 'fsid': '2000',
                   'root': {'uid': 123, 'device': 100}}
        backed = mounted | {'filesystem': 'fuse', 'source': 'fusefs', 'fsid': '1000', 'root': {'uid': 0}}
        image = SimpleNamespace(st_mode=stat.S_IFREG, st_size=request['source_bytes'] - 2 * filesystem.VERACRYPT_HEADER_REGION,
                                st_dev=123, st_ino=456)
        provider = SimpleNamespace(st_mode=stat.S_IFBLK, st_uid=0, st_rdev=100, st_dev=3, st_ino=99)
        with (patch.object(filesystem, 'observe_openbsd_mount', side_effect=lambda r: backed if r['path'] == auxiliary else mounted),
              patch.object(filesystem, 'mount_root_metadata', return_value=backed['root']),
              patch.object(filesystem, 'open_mount_directory', return_value=31), patch.object(filesystem.os, 'fstat'),
              patch.object(filesystem.os, 'close'), patch.object(filesystem.os, 'stat', return_value=image),
              patch.object(filesystem.os, 'lstat', return_value=provider),
              patch.object(filesystem, 'vnode_backing_identity', return_value={'source_device': 123, 'source_inode': 456}),
              patch.object(filesystem, 'raw_ffs1_identity', return_value={'filesystem': 'ufs1', 'filesystem_bytes': 257}) as read):
            record = filesystem.observe_openbsd_veracrypt_provider(request, 'ufs1')
            self.assertEqual(record['filesystem']['filesystem'], 'ufs1')
            self.assertEqual(record['mount_id'], 'fsid:2000')
            read.assert_called_once_with('vnd12', 100, provider='vnd')
            provider.st_rdev = 101
            with self.assertRaisesRegex(ValueError, 'assigned block device'):
                filesystem.observe_openbsd_veracrypt_provider(request, 'ufs1')

    def test_freebsd_zfs_requires_a_new_private_native_dataset(self):
        before = {'valid': True, 'mounts': []}
        target = '/srv/build/lurker/workspace/test/lurker-v01-12345678/mnt'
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
        target = '/srv/build/lurker/workspace/test/lurker-v01-12345678/mnt'
        mapper = '/dev/mapper/lurker_vc_12_3_4'
        source = '/var/run/lurker-run/0/bsd/fuse-lurker_vc_12_3_4'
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
        source = '/var/run/lurker-run/0/bsd/fuse-lurker_vc_12_3_4'
        request = {'schema': 1, 'lock': {}, 'path': '/srv/build/lurker/workspace/test/lurker-v01-12345678/mnt', 'source': source,
                   'action': 'released', 'source_bytes': 512 * 1024**2}
        with (patch.object(filesystem, 'guard_owner', return_value={'host_id': 'dragonflybsd'}),
              patch.object(filesystem.os.path, 'lexists', side_effect=lambda path: path == source) as exists):
            self.assertEqual(filesystem.observe_dragonfly_veracrypt_fuse(request, 'ntfs'), {'released': False})
            exists.side_effect = None
            exists.return_value = False
            self.assertEqual(filesystem.observe_dragonfly_veracrypt_fuse(request, 'ntfs'), {'released': True})

    def test_freebsd_alternate_formats_require_their_original_native_fuse_provider(self):
        before = {'valid': True, 'mounts': []}
        target, source = '/srv/build/lurker/workspace/test/lurker-v01-12345678/mnt', '/dev/md2'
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
        target, source = '/srv/build/lurker/workspace/test/lurker-v01-12345678/mnt', '/dev/md2@DATA'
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
