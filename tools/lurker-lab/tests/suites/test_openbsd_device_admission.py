"""Check OpenBSD device selection without opening any device."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.openbsd_crypto_disk_case import openbsd_crypto_disk_case
from lurker_lab.suites.openbsd_veracrypt_partition_case import openbsd_veracrypt_partition_case
from lurker_lab.suites.qa_catalog import qa_catalog


class OpenBSDDeviceAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        catalog, rows = qa_catalog(hosts=['openbsd'], reboot_hosts=set(),
                                   suites=['bsd-file-storage', 'openbsd-device-storage'])
        cls.devices = {row['key']: catalog['recipes'][row['recipe_sha256']] for row in rows
                       if row['id'] == 'V01' and '/inner/device/' in row['key']}

    def setUp(self):
        self.owner = dict(host_id='openbsd', uid=1300, machine='host', boot='123')
        self.identity = SimpleNamespace(**self.owner, system='OpenBSD', sudo='/usr/local/bin/sudo')
        self.enterContext(patch('platform.system', return_value='OpenBSD'))
        self.enterContext(patch('os.getuid', return_value=1300))
        self.enterContext(patch('os.geteuid', return_value=1300))

    def admit(self, recipe, assignments=()):
        case = Mock(recipe=recipe, planned={'key': recipe['key']}, plan={'schema': 3}, status='PASS', retained=[])
        case.block.side_effect = RuntimeError('device unavailable')
        run = openbsd_veracrypt_partition_case if '/veracrypt/' in recipe['key'] else openbsd_crypto_disk_case
        run(case, None, self.identity, None, None, self.owner, assignments)

    def test_package_devices_require_the_exact_paired_file_case_before_admission(self):
        self.assertEqual(len(self.devices), 12)
        for key, recipe in self.devices.items():
            with self.subTest(key=key):
                self.assertNotIn('native_virtual_disk', recipe['parameters'])
                self.assertIn(key.replace('/device/', '/file/'), recipe['requires'])
                with self.assertRaisesRegex(RuntimeError, 'device unavailable'):
                    self.admit(recipe)
                with self.assertRaises(ValueError):
                    self.admit(recipe | {'requires': recipe['requires'][:1]})
