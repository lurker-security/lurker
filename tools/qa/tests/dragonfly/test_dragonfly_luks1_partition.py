import hashlib
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch
from uuid import UUID

from lurker_lab.suites.dragonfly import dragonfly_luks1_partition as observer
from linux.test_linux_luks1_profile import header


class DragonFlyLuks1PartitionControls(unittest.TestCase):
    def setUp(self):
        self.node = {'device': 2, 'inode': 3, 'rdev': 4}
        self.partition = {'source': '/dev/ad1s1', 'node': self.node, 'length_bytes': 1071627776}
        self.info = SimpleNamespace(st_mode=stat.S_IFCHR | 0o600, st_uid=0, st_dev=2, st_ino=3, st_rdev=4)

    def test_aligned_reads_expose_only_public_metadata_and_its_digest(self):
        packet = header('aes')
        packet[72:78] = b'sha256'
        prefix = bytes(packet).ljust(2097152, b'\0')
        with (patch.object(observer.os, 'open', return_value=101), patch.object(observer.os, 'close') as close,
              patch.object(observer.os, 'fstat', return_value=self.info),
              patch.object(observer, 'dragonfly_device_node', return_value=self.node),
              patch.object(observer.os, 'pread', side_effect=(prefix[:1024], prefix, prefix)) as read):
            report = observer.dragonfly_luks1_partition_profile(self.partition)
        self.assertEqual(read.call_args_list, [call(101, 1024, 0), call(101, len(prefix), 0), call(101, len(prefix), 0)])
        close.assert_called_once_with(101)
        self.assertEqual(set(report), {'profile', 'metadata_sha256'})
        self.assertEqual(report['metadata_sha256'], hashlib.sha256(prefix).hexdigest())
        self.assertEqual(report['profile']['payload_bytes'], self.partition['length_bytes'] - len(prefix))
        self.assertNotIn('pppp', repr(report))

    def test_wrong_device_is_never_read(self):
        with (patch.object(observer.os, 'open', return_value=101), patch.object(observer.os, 'close') as close,
              patch.object(observer.os, 'fstat', return_value=self.info),
              patch.object(observer, 'dragonfly_device_node', return_value=self.node | {'rdev': 9}),
              patch.object(observer.os, 'pread') as read,
              self.assertRaisesRegex(ValueError, 'original raw partition node')):
            observer.dragonfly_luks1_partition_profile(self.partition)
        read.assert_not_called()
        close.assert_called_once_with(101)

    def test_generated_observer_refuses_unpinned_requests_without_native_access(self):
        for filesystem in ('ufs1', 'hammer2', 'ext4', 'exfat', 'ntfs'):
            source = observer.administrator_dragonfly_luks1_partition_source(filesystem)
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', source], input=b'{}',
                                    capture_output=True, check=False, timeout=5)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b'requires the assigned request and private mountpoint', result.stdout)
            self.assertFalse(result.stderr)

    def test_fuse_partition_binds_the_label_and_inner_volume_to_the_original_mappers(self):
        name = '123-456-0'
        target = '/srv/build/lurker/workspace/test/lurker-v01-abcdefgh/mnt'
        crypt = '/dev/mapper/lurker_luks1_123_456_0'
        linear = '/dev/mapper/lurker_linear_123_456_0'
        label = '/var/run/lurker-run/0/bsd/fuse-lurker_luks1_123_456_0'
        partition_uuid = UUID('12345678-1234-4321-9876-012345678901')
        partition = self.partition | {'partition_uuid': str(partition_uuid), 'offset_bytes': 1048576}
        source = partition['source']
        header = b'fixed closed metadata'
        profile = {'payload_offset': 2097152, 'payload_bytes': partition['length_bytes'] - 2097152}
        metadata = {'profile': profile, 'metadata_sha256': hashlib.sha256(header).hexdigest()}
        mount = {'source': label, 'filesystem': 'fuse', 'fsid': '0102030405060708', 'readonly': False, 'root': {'uid': 1300}}
        session = {'id': name, 'version': 1, 'backend': 'luks1', 'source': source, 'backing': source, 'readonly': False,
                   'identity': {'dev': self.node['device'], 'ino': self.node['inode']},
                   'physical': {'rdev': self.node['rdev'], 'bytes': partition['length_bytes'],
                                'metadata_id': f"dragonfly-gpt:{partition_uuid.hex}:1048576:{partition['length_bytes']}"},
                   'mapped': crypt, 'mounted': {'source': label, 'target': target, 'filesystem': 'fuse',
                                                'fsid': list(range(1, 9)), 'readonly': False},
                   'dragonfly_layer': {'backing': '/dev/vn3', 'identity': {'dev': 20, 'ino': 30}, 'metadata_sectors': 4096,
                                       'total_sectors': partition['length_bytes'] // 512}}
        volume = {'system': 'DragonFly', 'filesystem': 'exfat', 'filesystem_id': '1234abcd'}
        with (patch.object(observer, 'dragonfly_owned_sessions', return_value=[(name, session)]),
              patch.object(observer, 'read_dragonfly_mount', return_value=mount) as read_mount,
              patch.object(observer, 'dragonfly_live_mount', return_value={}),
              patch.object(observer, 'root_path', side_effect=lambda path, **kwargs: path),
              patch.object(observer, 'dragonfly_vnode_identity', return_value={'device': 20, 'inode': 30, 'rdev': 400}),
              patch.object(observer, 'bounded_regular_file', return_value=header),
              patch.object(observer, 'dragonfly_partition_use') as use,
              patch.object(observer, 'dragonfly_mapper_node', side_effect=lambda path: {'path': path, 'rdev': 500}),
              patch.object(observer, 'dragonfly_disk_output', return_value=''),
              patch.object(observer, 'dragonfly_luks1_mappers', return_value={}),
              patch.object(observer, 'dragonfly_luks1_partition_profile', return_value=metadata),
              patch.object(observer, 'dragonfly_encrypted_fuse_identity', return_value=volume) as identify):
            report = observer.dragonfly_luks1_partition_mount(partition, target, {'uid': 1300}, metadata, 'exfat')
            self.assertEqual(report['filesystem'], volume)
            self.assertEqual(report['mount']['source'], label)
            use.assert_called_once_with(partition, mapper=linear.rsplit('/', 1)[-1], metadata_device=400)
            identify.assert_called_once_with(crypt, 'exfat', profile['payload_bytes'])
            read_mount.return_value = mount | {'source': '/dev/fuse'}
            with self.assertRaisesRegex(ValueError, 'original writable native session'):
                observer.dragonfly_luks1_partition_mount(partition, target, {'uid': 1300}, metadata, 'exfat')

    def test_fuse_partition_is_not_released_while_its_mount_label_exists(self):
        crypt = '/dev/mapper/lurker_luks1_123_456_0'
        label = '/var/run/lurker-run/0/bsd/fuse-lurker_luks1_123_456_0'
        request = {'schema': 1, 'lock': {}, 'action': 'idle', 'target': None, 'assignment': {},
                   'partition': self.partition, 'closed_crypt': crypt}
        with (patch.object(observer, 'guard_owner', return_value={'host_id': 'dragonflybsd'}),
              patch.object(observer, 'dragonfly_assigned_partition', return_value=self.partition),
              patch.object(observer, 'dragonfly_partition_use'),
              patch.object(observer.os.path, 'lexists', side_effect=lambda path: path == label) as exists):
            with self.assertRaisesRegex(ValueError, 'FUSE mount label'):
                observer.observe_dragonfly_luks1_partition(request, 'ntfs')
            self.assertEqual(exists.call_args_list, [call(crypt), call(label)])
            exists.side_effect = None
            exists.return_value = False
            self.assertEqual(observer.observe_dragonfly_luks1_partition(request, 'ntfs')['partition'], self.partition)


if __name__ == '__main__':
    unittest.main()
