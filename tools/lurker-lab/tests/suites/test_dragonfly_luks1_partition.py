import hashlib
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from lurker_lab.suites import dragonfly_luks1_partition as observer
from test_linux_luks1_profile import header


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
        for filesystem in ('ufs1', 'hammer2'):
            source = observer.administrator_dragonfly_luks1_partition_source(filesystem)
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', source], input=b'{}',
                                    capture_output=True, check=False, timeout=5)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b'requires the assigned request and private mountpoint', result.stdout)
            self.assertFalse(result.stderr)


if __name__ == '__main__':
    unittest.main()
