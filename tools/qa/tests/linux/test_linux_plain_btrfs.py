import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux import linux_plain_btrfs as backing


class LinuxPlainBackingTests(unittest.TestCase):
    def test_packaged_fusermount_accepts_a_read_only_group_only_on_the_helper(self):
        helper = '/usr/bin/fusermount3'
        info = SimpleNamespace(st_uid=0, st_gid=42, st_mode=0o104755, st_nlink=1)

        def protected(path, directory=False, **kwargs):
            if not directory or path != Path('/usr/bin'):
                raise ValueError('untrusted')
            return path

        with (patch('shutil.which', return_value=helper), patch.object(Path, 'lstat', return_value=info),
              patch.object(Path, 'resolve', lambda path, **kwargs: path),
              patch.object(backing, 'root_path', side_effect=protected) as check):
            self.assertEqual(backing.plain_tool('fusermount3'), helper)
            check.assert_called_once_with(Path('/usr/bin'), directory=True)
            for change in (dict(st_uid=1000), dict(st_mode=0o104775), dict(st_mode=0o120777), dict(st_nlink=2)):
                with patch.multiple(info, **change), self.assertRaises(ValueError):
                    backing.plain_tool('fusermount3')
            with self.assertRaises(ValueError):
                backing.plain_tool('mount')
            check.side_effect = ValueError('untrusted parent')
            with self.assertRaisesRegex(ValueError, 'parent'):
                backing.plain_tool('fusermount3')

    def test_reopened_backing_requires_both_uuids_and_original_data_directory(self):
        filesystem = {'filesystem_uuid': 'volume', 'device_uuid': 'btrfs-device', 'device_path': '/dev/loop6'}
        directory = {'inode': 256, 'device': 1791}
        original = {'backing': {'filesystem': filesystem}, 'directory': directory}
        reopened = {'backing': {'filesystem': filesystem | {'device_path': '/dev/loop1'}},
                    'directory': directory | {'device': 1794}}
        self.assertTrue(backing.same_plain_btrfs(original, reopened))
        for field in ('filesystem_uuid', 'device_uuid'):
            changed = reopened | {'backing': {'filesystem': filesystem | {field: 'different'}}}
            self.assertFalse(backing.same_plain_btrfs(original, changed))
        self.assertFalse(backing.same_plain_btrfs(original, reopened | {'directory': directory | {'inode': 257}}))
        compile(backing.administrator_plain_btrfs_source(allow_reboot=True), '<reboot-btrfs>', 'exec')

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux boot record required")
    def test_interrupted_reboot_retires_only_the_unmounted_original(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        transaction = 'a' * 32
        directory = base / transaction
        journal, target = directory / 'journal', directory / 'backing'
        journal.mkdir(parents=True)
        target.mkdir()
        image = journal / 'backing.img'
        image.write_bytes(b'private test file')
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        owner = {'uid': os.getuid()}
        claim = dict(lock=owner, transaction=transaction, reboot=True, image=str(image), mountpoint=str(target),
                     reboot_volumes=dict(source=os.statvfs(image).f_fsid, underlay=os.statvfs(target).f_fsid),
                     source=backing.storage_source_record(image.lstat()), underlay=backing.mount_root_metadata(target.lstat()))
        (journal / 'claim.json').write_text(json.dumps(claim))
        (journal / 'mounted.json').write_text(json.dumps({'boot': 'previous'}))
        marker = {'from': 'wrong', 'boot': boot}
        request = dict(schema=1, action='retire-after-reboot', transaction=transaction, lock=owner)

        def protected(path, *args):
            if path.name in marker:
                return SimpleNamespace(read_text=lambda: marker[path.name])
            return path

        with (patch.object(backing, 'PLAIN_BASE', base),
              patch.object(backing, 'root_path', side_effect=protected),
              patch.object(backing, 'root_directory', return_value=journal),
              patch.object(backing, 'guard_owner', return_value=owner),
              patch.object(backing, 'plain_mount_row', return_value=None) as mount,
              patch.object(backing, 'encrypted_control_unreferenced', return_value={'kernel_loops': 0}) as release,
              patch.object(backing, 'storage_native_command') as command, patch.object(backing, 'save_record')):
            with self.assertRaises(ValueError):
                backing.plain_btrfs_operation(request)
            with self.assertRaisesRegex(ValueError, 'confirmed reboot'):
                backing.plain_btrfs_operation(request, allow_reboot=True)
            marker['from'] = 'previous'
            mount.return_value = {'id': 7}
            with self.assertRaisesRegex(ValueError, 'old mount'):
                backing.plain_btrfs_operation(request, allow_reboot=True)
            release.assert_not_called()
            self.assertTrue(image.exists())
            mount.return_value = None
            result = backing.plain_btrfs_operation(request, allow_reboot=True)
            self.assertEqual(result['status'], 'retired')
            self.assertFalse(image.exists())
            self.assertFalse(target.exists())
            release.assert_called_once()
            command.assert_not_called()

    def test_reopen_rebinds_device_numbers_only_on_the_original_volume(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        target, image = root / 'mnt', root / 'image'
        target.mkdir()
        image.touch()
        source = backing.storage_source_record(image.lstat())
        underlay = backing.mount_root_metadata(target.lstat())
        volumes = {'source': os.statvfs(image).f_fsid, 'underlay': os.statvfs(target).f_fsid}
        claim = {'image': str(image), 'mountpoint': str(target), 'reboot_volumes': volumes,
                 'source': source | {'device': 100}, 'underlay': underlay | {'device': 101}}
        marker = {'from': 'boot-1', 'boot': 'boot-2'}
        with (patch.object(backing, 'root_path', side_effect=lambda path: SimpleNamespace(
                read_text=lambda: marker[path.name])),
              patch.object(backing, 'plain_mount_row', return_value=None),
              patch.object(backing, 'encrypted_control_unreferenced', return_value={'kernel_loops': 0}) as release,
              patch.object(backing, 'plain_tool', return_value='/usr/bin/mount'),
              patch.object(backing, 'storage_native_command') as command):
            with self.assertRaisesRegex(ValueError, 'different backing file or underlay filesystem'):
                backing.reopen_plain_btrfs(claim | {'reboot_volumes': volumes | {'source': volumes['source'] + 1}},
                                           {'boot': 'boot-1'}, 'boot-2', root)
            command.assert_not_called()
            observed, _ = backing.reopen_plain_btrfs(claim, {'boot': 'boot-1'}, 'boot-2', root)
            self.assertEqual(observed, claim | {'source': source, 'underlay': underlay})
            release.assert_called_once_with(observed)
            command.assert_called_once()

    def test_ufs1_backing_requires_its_driver_and_verified_formatter(self):
        formatter = {'path': '/usr/local/bin/makefs-freebsd', 'sha256': 'a' * 64}
        code = backing.administrator_plain_btrfs_source('ufs1', native_filesystem='ufs', ufs1_formatter=formatter)
        compile(code, '<plain-linux-ufs1-backing>', 'exec')
        self.assertNotIn('lurker_lab.', code)
        with self.assertRaisesRegex(ValueError, 'verified formatter'):
            backing.administrator_plain_btrfs_source('ufs1', native_filesystem='ufs')
        with self.assertRaisesRegex(ValueError, 'filesystem is not assigned'):
            backing.administrator_plain_btrfs_source('ufs1', native_filesystem='fuse.ufs', ufs1_formatter=formatter)

    def test_ufs1_superblock_extent_must_fit_the_verified_whole_loop(self):
        packet = bytearray(1376)
        struct.pack_into('<I', packet, 36, 131072)
        struct.pack_into('<III', packet, 48, 32768, 4096, 8)
        packet[-4:] = b'\x54\x19\x01\x00'
        self.assertEqual(backing.plain_ufs1_geometry(bytes(packet), backing.IMAGE_BYTES)['filesystem_bytes'], backing.IMAGE_BYTES)
        with self.assertRaisesRegex(ValueError, 'does not fit'):
            backing.plain_ufs1_geometry(bytes(packet), backing.IMAGE_BYTES - 512)
    def test_administrator_source_refuses_foreign_and_oversized_requests(self):
        for filesystem in (*backing.FORMATTERS, 'zfs'):
            code = backing.administrator_plain_btrfs_source(filesystem)
            compile(code, '<plain-linux-backing>', 'exec')
            self.assertNotIn('lurker_lab.', code)
            for packet in (b'{}', b'{"schema":1,"schema":1}', b'x' * 16385):
                completed = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', code],
                                           input=packet, capture_output=True, timeout=5)
                self.assertEqual(completed.returncode, 1)
                self.assertEqual(json.loads(completed.stdout)['status'], 'refused')

    def test_openzfs_excludes_an_additional_root_mount_or_dataset(self):
        claim = {'transaction': 'b' * 32}
        name = backing.plain_zfs_name(claim)
        row = {'source': name, 'filesystem': 'zfs', 'mountpoint': '/fixture'}
        for source in (name, name + '/dataset', name + '@snapshot'):
            extra = row | {'source': source, 'mountpoint': '/unassigned'}
            with (patch.object(backing, 'mount_inventory', return_value=[row, extra]),
                  patch.object(backing, 'read_linux_zfs_pool') as observer,
                  self.assertRaisesRegex(ValueError, 'unassigned root or dataset')):
                backing.plain_zfs_observation(claim, row)
            observer.assert_not_called()

    def test_ntfs_requires_the_selected_driver_and_private_owner(self):
        point = str(Path(self.enterContext(tempfile.TemporaryDirectory())).resolve())
        claim = {'mountpoint': point, 'image': '/protected/backing.img', 'source': {'inode': 77},
                 'lock': {'uid': 1001}, 'gid': 1002}
        row = {'id': 14, 'source': '/dev/loop12', 'root': '/', 'filesystem': 'ntfs3',
               'options': ['rw', 'nodev', 'nosuid', 'noexec']}
        mount = {'source': row['source'], 'filesystem': 'ntfs3', 'readonly': False, 'mount_id': '14',
                 'root': {'uid': 1001, 'gid': 1002, 'mode': 0o40700}}
        loop = {'readonly': False, 'autoclear': True, 'bytes': backing.IMAGE_BYTES}
        geometry = {'filesystem_bytes': backing.IMAGE_BYTES - 512, 'filesystem_id': '0123456789abcdef'}
        with (patch.object(backing, 'linux_mount_identity', return_value=mount) as mount_probe,
              patch.object(backing, 'observe_linux_loop', return_value=loop),
              patch.object(backing, 'plain_block_identity', return_value=geometry) as filesystem):
            observed = backing.plain_backing_observation(claim, row, 'ntfs', native_filesystem='ntfs3')
            self.assertEqual(observed['filesystem'], geometry)
            filesystem.assert_called_once_with(claim, mount, loop, 'ntfs')
            for native in ('ntfs', 'fuseblk'):
                with self.assertRaisesRegex(ValueError, 'assigned writable filesystem'):
                    backing.plain_backing_observation(claim, row | {'filesystem': native}, 'ntfs', native_filesystem='ntfs3')
            fuse = row | {'filesystem': 'fuseblk'}
            with self.assertRaisesRegex(ValueError, 'assigned native mount row'):
                backing.plain_backing_observation(claim, fuse, 'ntfs', native_filesystem='ntfs-3g')
            mount_probe.return_value = mount | {'filesystem': 'fuseblk'}
            observed = backing.plain_backing_observation(claim, fuse, 'ntfs', native_filesystem='ntfs-3g')
            self.assertEqual(observed['filesystem'], geometry)
            mount_probe.return_value['root'] = mount['root'] | {'mode': 0o40777}
            with self.assertRaisesRegex(ValueError, 'assigned native mount row'):
                backing.plain_backing_observation(claim, fuse, 'ntfs', native_filesystem='ntfs-3g')
            mount_probe.return_value = mount | {'root': mount['root'] | {'mode': 0o40777}}
            with self.assertRaisesRegex(ValueError, 'assigned native mount row'):
                backing.plain_backing_observation(claim, row, 'ntfs', native_filesystem='ntfs3')
            backing.plain_backing_observation(claim, row, 'ntfs', native_filesystem='ntfs3', require_private_root=False)
            mount_probe.return_value = mount | {'root': mount['root'] | {'uid': 1003, 'mode': 0o40777}}
            with self.assertRaisesRegex(ValueError, 'assigned native mount row'):
                backing.plain_backing_observation(claim, row, 'ntfs', native_filesystem='ntfs3', require_private_root=False)
        with self.assertRaisesRegex(ValueError, 'filesystem is not assigned'):
            backing.administrator_plain_btrfs_source('ntfs', native_filesystem='fuseblk')
        compile(backing.administrator_plain_btrfs_source('ntfs', native_filesystem='ntfs-3g'), '<plain-ntfs-3g>', 'exec')

    def test_an_unrelated_loop_is_refused_before_reading_the_image_superblock(self):
        with patch.object(backing, 'open_mount_directory') as opening:
            with self.assertRaisesRegex(ValueError, 'different whole loop'):
                backing.plain_block_identity({}, {'filesystem_device': '7:12'}, {'block_device': 1805}, 'ext4')
        opening.assert_not_called()

    def test_anonymous_hammer2_mount_keeps_the_verified_whole_loop(self):
        mount = {'filesystem_device': '0:56', 'source': '/dev/loop12'}
        loop = {'block_device': os.makedev(7, 12), 'loop': '/dev/loop12', 'bytes': backing.IMAGE_BYTES}
        header = b'x' * 512
        observed = {'filesystem': 'hammer2', 'filesystem_bytes': backing.IMAGE_BYTES}
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        image = directory / 'backing.img'
        image.write_bytes(header)
        claim = {'image': str(image), 'source': backing.storage_source_record(image.stat())}
        with patch.object(backing, 'decode_hammer2_superblock', return_value=observed) as decode:
            self.assertEqual(backing.plain_block_identity(claim, mount, loop, 'hammer2'), observed)
            decode.assert_called_once_with(header, loop['bytes'])
            decode.reset_mock()
            for wrong_mount in (mount | {'source': '/dev/loop13'}, mount | {'filesystem_device': '0:0'},
                                mount | {'filesystem_device': '7:13'}):
                with self.assertRaisesRegex(ValueError, 'different whole loop'):
                    backing.plain_block_identity(claim, wrong_mount, loop, 'hammer2')
            with self.assertRaisesRegex(ValueError, 'different whole loop'):
                backing.plain_block_identity(claim, mount, loop, 'ext4')
            decode.assert_not_called()

    def test_exfat_backing_requires_the_private_projected_login_owner(self):
        point = str(Path(self.enterContext(tempfile.TemporaryDirectory())).resolve())
        claim = {'mountpoint': point, 'image': '/protected/backing.img', 'source': {'inode': 77},
                 'lock': {'uid': 1001}, 'gid': 1002}
        row = {'id': 14, 'source': '/dev/loop12', 'root': '/', 'filesystem': 'exfat',
               'options': ['rw', 'nodev', 'nosuid', 'noexec']}
        owner = {'uid': 1001, 'gid': 1002, 'mode': 0o40700}
        mount = {'source': row['source'], 'filesystem': 'exfat', 'readonly': False, 'mount_id': '14', 'root': owner}
        loop = {'loop': '/dev/loop12', 'readonly': False, 'autoclear': True, 'bytes': backing.IMAGE_BYTES}
        geometry = {'filesystem_bytes': backing.IMAGE_BYTES, 'filesystem_id': '0123abcd'}
        with (patch.object(backing, 'linux_mount_identity', return_value=mount) as mount_probe,
              patch.object(backing, 'observe_linux_loop', return_value=loop),
              patch.object(backing, 'plain_block_identity', return_value=geometry) as filesystem):
            self.assertEqual(backing.plain_backing_observation(claim, row, 'exfat')['filesystem'], geometry)
            filesystem.reset_mock()
            mount_probe.return_value = mount | {'root': owner | {'mode': 0o40755}}
            with self.assertRaisesRegex(ValueError, 'assigned native mount row'):
                backing.plain_backing_observation(claim, row, 'exfat')
            filesystem.assert_not_called()

    def test_capacity_refuses_before_creating_an_image_or_mountpoint(self):
        owner = {'uid': 1001}
        request = {'schema': 1, 'lock': owner, 'transaction': '9' * 32, 'action': 'prepare'}
        capacity = SimpleNamespace(f_bavail=5, f_frsize=4096)
        with (patch.object(backing, 'guard_owner', return_value=owner), patch.object(backing, 'plain_tool'),
              patch.object(backing.os, 'statvfs', return_value=capacity),
              patch.object(backing, 'root_directory') as allocate):
            observed = backing.plain_btrfs_operation(request)
        allocate.assert_not_called()
        self.assertEqual(observed, {'schema': 1, 'transaction': request['transaction'], 'status': 'blocked',
                                    'path': str(backing.PLAIN_BASE.parent), 'required_bytes': backing.IMAGE_BYTES,
                                    'available_bytes': 20480})

    def test_mount_proof_requires_the_loop_and_held_native_btrfs_root(self):
        point = str(Path(self.enterContext(tempfile.TemporaryDirectory())).resolve())
        claim = {'mountpoint': point, 'image': '/protected/backing.img', 'source': {'inode': 77}, 'lock': {'uid': 1001}}
        row = {'id': 14, 'source': '/dev/loop12', 'root': '/', 'filesystem': 'btrfs',
               'options': ['rw', 'nodev', 'nosuid', 'noexec']}
        mount = {'source': row['source'], 'filesystem': 'btrfs', 'readonly': False, 'mount_id': '14', 'root': {'uid': 0}}
        loop = {'loop': '/dev/loop12', 'readonly': False, 'autoclear': True, 'bytes': backing.IMAGE_BYTES}
        geometry = {'device_bytes': backing.IMAGE_BYTES, 'bytes_used': 8192, 'filesystem_uuid': 'native-btrfs-uuid'}
        with (patch.object(backing, 'linux_mount_identity', return_value=mount) as mount_probe,
              patch.object(backing, 'observe_linux_loop', return_value=loop) as loop_probe,
              patch.object(backing, 'linux_btrfs_identity', return_value=geometry) as btrfs_probe):
            observed = backing.plain_backing_observation(claim, row)
            self.assertEqual(observed['loop'], loop)
            self.assertNotIn('bytes_used', observed['filesystem'])
            self.assertEqual(btrfs_probe.call_args.kwargs, {'expected_loop': '/dev/loop12'})
            self.assertEqual(loop_probe.call_args.args[0]['expected_image'], claim['source'])
            self.assertEqual(mount_probe.call_count, 2)
            for original, probe, change in ((mount, mount_probe, {'mount_id': '15'}),
                                            (loop, loop_probe, {'autoclear': False}),
                                            (geometry, btrfs_probe, {'device_bytes': 1024})):
                probe.return_value = original | change
                with self.assertRaises(ValueError):
                    backing.plain_backing_observation(claim, row)
                probe.return_value = original
