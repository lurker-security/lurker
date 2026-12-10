import json
import subprocess
import sys
import unittest

from lurker_lab.suites.linux_ufs_device_fixture import administrator_ufs_device_source


class UfsDeviceFixtureControls(unittest.TestCase):
    def test_native_fixture_rejects_caller_supplied_devices_before_native_work(self):
        request = {'schema': 1, 'transaction': 'a'*32, 'lock': {}, 'action': 'prepare', 'device': '/dev/vda'}
        for filesystem in ('ufs1', 'btrfs', 'ext4', 'xfs'):
            with self.subTest(filesystem=filesystem):
                program = administrator_ufs_device_source(filesystem=filesystem)
                compile(program, f'<{filesystem}-device-fixture>', 'exec')
                result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program],
                                        input=json.dumps(request).encode(), capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, b'')
                self.assertEqual(json.loads(result.stdout)['state'], 'refused')
        with self.assertRaisesRegex(ValueError, 'Unknown owned device fixture filesystem'):
            administrator_ufs_device_source(filesystem='ntfs')
