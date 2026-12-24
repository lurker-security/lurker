import json
import stat
import struct
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.freebsd import freebsd_plain_ufs2 as backing


class FreeBSDPlainUfs2Tests(unittest.TestCase):
    def test_fixed_program_refuses_malformed_request_without_project_imports(self):
        for filesystem in ('ufs1', 'ufs2', 'ext4', 'hammer2', 'exfat', 'ntfs', 'zfs'):
            source = backing.administrator_plain_ufs2_source(filesystem)
            compile(source, '<native-plain-ufs>', 'exec')
            self.assertNotIn('lurker_lab.', source)
            for request in (b'{}', b'{"schema":1,"schema":1}', b'X' * 16385):
                completed = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', source],
                                           input=request, capture_output=True, timeout=5)
                self.assertEqual(completed.returncode, 1)
                self.assertEqual(json.loads(completed.stdout)['status'], 'refused')

    def test_capacity_is_rejected_before_mutation(self):
        owner = {'uid': 501}
        request = {'schema': 1, 'lock': owner, 'transaction': '4' * 32, 'action': 'prepare'}
        limits = SimpleNamespace(f_bavail=20, f_frsize=4096)
        with (patch.object(backing.platform, 'system', return_value='FreeBSD'),
              patch.object(backing, 'guard_owner', return_value=owner),
              patch.object(backing.os, 'statvfs', return_value=limits),
              patch.object(backing, 'root_directory') as allocate):
            observed = backing.plain_ufs2_operation(request)
        allocate.assert_not_called()
        self.assertEqual(observed, {'schema': 1, 'transaction': request['transaction'], 'status': 'blocked',
                                    'path': str(backing.PLAIN_BASE.parent), 'required_bytes': backing.IMAGE_BYTES,
                                    'available_bytes': 81920})

    def test_reopened_ufs2_preserves_the_original_image_and_filesystem(self):
        prior = {'boot': 'old', 'backing': {'root': {'inode': 2, 'device': 5},
                                            'device': {'unit': 'md0', 'source_inode': 14},
                                            'superblock': {'filesystem_id': '0000000100000002'}},
                 'directory': {'device': 5, 'inode': 20}}
        reopened = prior | {'boot': 'new', 'backing': prior['backing'] | {'root': {'inode': 2, 'device': 6}},
                            'directory': {'device': 6, 'inode': 20}}
        self.assertTrue(backing.same_reopened_ufs2(prior, reopened))
        for key in ('device', 'superblock'):
            replaced = reopened['backing'] | {key: {}}
            self.assertFalse(backing.same_reopened_ufs2(prior, reopened | {'backing': replaced}))
        compile(backing.administrator_plain_ufs2_source(allow_reboot=True), '<native-ufs2-reboot>', 'exec')

    def test_native_mount_joins_the_assigned_md_character_device_and_plain_superblock(self):
        point = '/srv/build/lurker/protected/lab/plain-ufs2/fixture/backing'
        claim = {'mountpoint': point, 'unit': 'md5'}
        row = {'source': '/dev/md5', 'type': 'ufs', 'flags': ['rw', 'soft-updates']}
        native = {'path': '/dev/md5', 'bytes': backing.IMAGE_BYTES}
        node = SimpleNamespace(st_mode=stat.S_IFCHR | 0o600, st_uid=0, st_rdev=91)
        root = {'device': 91, 'uid': 0, 'mode': stat.S_IFDIR | 0o755}
        superblock = {'mount_id': 'fsid:1234567890abcdef', 'bytes': backing.IMAGE_BYTES}
        with (patch.object(backing, 'plain_md', return_value=native), patch.object(backing.os, 'lstat', return_value=node),
              patch.object(backing, 'mount_root_metadata', return_value=root) as metadata,
              patch.object(backing, 'plain_mount_row', return_value=row),
              patch.object(backing, 'freebsd_ufs2_identity', return_value=superblock) as decode):
            observed = backing.plain_ufs2_observation(claim, row, lambda argv: 'native-superblock')
            self.assertEqual(observed, {'device': native, 'row': row, 'root': root, 'superblock': superblock})
            decode.assert_called_once_with('native-superblock', backing.IMAGE_BYTES, plain=True, filesystem='ufs2')
            backing.plain_ufs2_observation(claim, row, lambda argv: 'native-superblock', filesystem='ufs1')
            decode.assert_called_with('native-superblock', backing.IMAGE_BYTES, plain=True, filesystem='ufs1')
            with self.assertRaisesRegex(ValueError, 'original writable memory disk'):
                backing.plain_ufs2_observation(claim, row | {'source': '/dev/md6'}, lambda argv: 'native-superblock')
            metadata.return_value = root | {'device': 105}
            with self.assertRaisesRegex(ValueError, 'original native provider'):
                backing.plain_ufs2_observation(claim, row, lambda argv: 'native-superblock')

    def test_fuse_mount_joins_login_owner_md_device_and_volume_serial(self):
        point = '/srv/build/lurker/protected/lab/plain-ntfs/fixture/backing'
        claim = {'mountpoint': point, 'unit': 'md5', 'lock': {'uid': 501}, 'gid': 20}
        row = {'source': '/dev/md5', 'type': 'fusefs', 'flags': ['rw']}
        device = {'path': '/dev/md5', 'bytes': backing.IMAGE_BYTES}
        node = SimpleNamespace(st_mode=stat.S_IFCHR | 0o600, st_uid=0, st_dev=1, st_ino=92, st_rdev=91)
        directory = object()
        root = {'device': 92, 'uid': 501, 'gid': 20, 'mode': 0o40700}
        boot = b'\0' * 512
        serial = {'filesystem_id': '1234567890abcdef'}
        with (patch.object(backing, 'plain_md', return_value=device),
              patch.object(backing, 'open_mount_directory', return_value=33),
              patch.object(backing.os, 'fstat', side_effect=(directory, node)),
              patch.object(backing.os, 'lstat', side_effect=(node, directory)),
              patch.object(backing.os, 'open', return_value=34), patch.object(backing.os, 'close'),
              patch.object(backing.os, 'pread', return_value=boot) as read,
              patch.object(backing, 'mount_root_metadata', return_value=root),
              patch.object(backing, 'plain_mount_row', return_value=row),
              patch.object(backing, 'decode_ntfs_boot_sector', return_value=serial) as decode):
            observed = backing.plain_fuse_observation(claim, row, lambda argv: 'ntfs', 'ntfs')
            self.assertEqual(observed, {'device': device, 'row': row, 'root': root, 'superblock': serial})
            read.assert_called_once_with(34, 512, 0)
            decode.assert_called_once_with(boot, device['bytes'])
            with self.assertRaisesRegex(ValueError, 'original writable memory disk'):
                backing.plain_fuse_observation(claim, row | {'source': '/dev/md6'}, lambda argv: 'ntfs', 'ntfs')

    def test_ext4_mount_requires_extents_without_a_journal_and_the_original_provider(self):
        point = '/srv/build/lurker/protected/lab/plain-ext4/fixture/backing'
        claim = {'mountpoint': point, 'unit': 'md5'}
        row = {'source': '/dev/md5', 'type': 'ext2fs', 'flags': ['rw']}
        device = {'path': '/dev/md5', 'bytes': backing.IMAGE_BYTES}
        root = {'device': 91, 'uid': 0, 'mode': 0o40755}
        superblock = bytearray(1024)
        superblock[0x38:0x3a] = b'\x53\xef'
        struct.pack_into('<I', superblock, 0x04, backing.IMAGE_BYTES // 4096)
        struct.pack_into('<I', superblock, 0x18, 2)
        struct.pack_into('<I', superblock, 0x60, 0x40)
        superblock[0x68:0x78] = bytes(range(1, 17))
        directory = object()
        with (patch.object(backing, 'plain_md', return_value=device),
              patch.object(backing, 'open_mount_directory', return_value=33),
              patch.object(backing.os, 'fstat', return_value=directory),
              patch.object(backing.os, 'lstat', return_value=directory),
              patch.object(backing.os, 'close'),
              patch.object(backing, 'mount_root_metadata', return_value=root),
              patch.object(backing, 'plain_mount_row', return_value=row),
              patch.object(backing, 'read_plain_md_bytes', return_value=(bytes(superblock), 91)) as read):
            observed = backing.plain_ext4_observation(claim, row, lambda argv: '')
            self.assertEqual(observed['superblock']['filesystem_id'], '01020304-0506-0708-090a-0b0c0d0e0f10')
            read.assert_called_once_with('/dev/md5', 1024, 1024)
            read.return_value = bytes(superblock), 92
            with self.assertRaisesRegex(ValueError, 'original native provider'):
                backing.plain_ext4_observation(claim, row, lambda argv: '')
            struct.pack_into('<I', superblock, 0x5c, 4)
            read.return_value = bytes(superblock), 91
            with self.assertRaisesRegex(ValueError, 'journal profile'):
                backing.plain_ext4_observation(claim, row, lambda argv: '')

    def test_hammer2_needs_one_data_pair_and_reserves_its_full_image(self):
        cluster = '3d299f61-f51e-11f1-b23c-3709647ad8bf'
        filesystem = '3d299f63-f51e-11f1-b23c-3709647ad8bf'
        record = f'PFS "DATA"\n    clid {cluster}\n    fsid {filesystem}\n'
        self.assertEqual(backing.plain_hammer2_data(record), {
            'filesystem': 'hammer2', 'pfs_fsid': filesystem, 'cluster_uuid': cluster,
        })
        for malformed in (record + record, record.replace('DATA', 'LOCAL'),
                          record.replace(cluster, '00000000-0000-0000-0000-000000000000')):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                backing.plain_hammer2_data(malformed)
        request = {'schema': 1, 'lock': {'uid': 501}, 'transaction': '4' * 32, 'action': 'prepare'}
        limits = SimpleNamespace(f_bavail=512 * 1024**2, f_frsize=1)
        with (patch.object(backing.platform, 'system', return_value='FreeBSD'),
              patch.object(backing, 'guard_owner', return_value=request['lock']),
              patch.object(backing.os, 'statvfs', return_value=limits),
              patch.object(backing, 'root_directory') as allocate):
            observed = backing.plain_ufs2_operation(request, filesystem='hammer2')
        allocate.assert_not_called()
        self.assertEqual((observed['status'], observed['required_bytes']), ('blocked', 1024**3))

    def test_zfs_requires_the_original_legacy_dataset_on_a_single_md_vdev(self):
        pool = 'lurker_qa_' + 'a' * 32
        device = {'path': '/dev/md5', 'bytes': backing.IMAGE_BYTES}
        facts = {
            'list': f'{pool}\t5555\t503316480\tONLINE',
            'status': f'pool: {pool}\nstate: ONLINE\nconfig:\n\nNAME STATE READ WRITE CKSUM\n'
                      f'{pool} ONLINE 0 0 0\n/dev/md5 ONLINE 0 0 0\n\nerrors: No known data errors',
            'dataset': f'{pool}\t4444\tlegacy\tno',
            'cachefile': 'none',
        }

        def output(argv):
            return facts['dataset' if argv[0] == '/sbin/zfs' else 'cachefile' if argv[1] == 'get' else argv[1]]

        original = backing.plain_zfs_pool(pool, device, output, mounted=False)
        self.assertEqual((original['pool_guid'], original['dataset_guid'], original['vdev']), ('5555', '4444', '/dev/md5'))
        with self.assertRaisesRegex(ValueError, 'single legacy dataset'):
            backing.plain_zfs_pool(pool, device, output, mounted=True)
        facts['dataset'] = facts['dataset'].replace('\tno', '\tyes')
        self.assertEqual(backing.plain_zfs_pool(pool, device, output, mounted=True), original)
        facts['status'] = facts['status'].replace('/dev/md5', '/dev/md6')
        with self.assertRaisesRegex(ValueError, 'different vdev'):
            backing.plain_zfs_pool(pool, device, output, mounted=True)
        facts['cachefile'] = '/boot/zfs/zpool.cache'
        with self.assertRaisesRegex(ValueError, 'system cache file'):
            backing.plain_zfs_pool(pool, device, output, mounted=True)
