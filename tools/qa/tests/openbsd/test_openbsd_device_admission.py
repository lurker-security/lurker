"""Check OpenBSD device selection without opening any device."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.bsd.bsd_veracrypt_lifecycle import bsd_veracrypt_lifecycle_recipe
from lurker_lab.suites.openbsd.openbsd_crypto_disk import OPENBSD_CRYPTO_DISK_FILESYSTEMS
from lurker_lab.suites.openbsd.openbsd_crypto_disk_case import (
    OpenBSDSoftraidDiskCase, openbsd_crypto_disk_case, openbsd_crypto_disk_recipe,
)
from lurker_lab.suites.openbsd.openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS
from lurker_lab.suites.openbsd.openbsd_veracrypt_partition_case import openbsd_veracrypt_partition_case
from lurker_lab.suites.planning.execution_order import with_file_prerequisite
from lurker_lab.suites.planning.product_scope import require_product_scope
from lurker_lab.suites.planning.qa_catalog import qa_catalog


class OpenBSDDeviceAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        recipes = [openbsd_crypto_disk_recipe(fs, backend=backend)
                   for backend in ('softraid', 'raid1c') for fs in OPENBSD_CRYPTO_DISK_FILESYSTEMS]
        recipes.extend(bsd_veracrypt_lifecycle_recipe('openbsd', filesystem=fs, assigned=True)
                       for fs in ('ufs1', None, *OPENBSD_EXCHANGE_TOOLS))
        cls.devices = {r['key']: with_file_prerequisite(r) for r in recipes}

    def test_planner_and_worker_refuse_disk_cases(self):
        with self.assertRaisesRegex(ValueError, 'unavailable QA suite'):
            qa_catalog(hosts=['openbsd'], reboot_hosts=set(), suites=['openbsd-device-storage'])
        for recipe in self.devices.values():
            with self.assertRaisesRegex(ValueError, 'physical disk tests are disabled'):
                require_product_scope(recipe)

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

    def test_invalid_guest_assignment_never_selects_a_later_disk(self):
        first = dict(kind='guest-disk', serial='first', transport='scsi', bytes=512 * 1024**2)
        second = first | {'serial': 'second'}
        invalid = first | {'transport': 'other'}
        gpt = {'partition_uuid': '10203040-5060-4708-8090-a0b0c0d0e0f0'}
        with (patch('lurker_lab.suites.openbsd.openbsd_crypto_disk_case.OpenBSDSoftraidDiskCase') as worker,
              patch('lurker_lab.suites.openbsd.openbsd_veracrypt_partition_case.administrator_python') as admin):
            admin.side_effect = AssertionError('unexpected native observer')
            for backend, rows in (('softraid', [invalid, second]),
                                  ('raid1c', [invalid, second, first | {'serial': 'third'}]),
                                  ('veracrypt', [invalid | gpt, second | gpt])):
                recipe = next(r for k, r in self.devices.items() if f'/{backend}/ufs2/' in k)
                with self.subTest(backend=backend), self.assertRaisesRegex(RuntimeError, 'device unavailable'):
                    self.admit(recipe, rows)
            worker.assert_not_called()
            admin.assert_not_called()

    def test_whole_disk_selection_preserves_order_and_excludes_the_gpt_disk(self):
        first = dict(kind='guest-disk', serial='first', transport='scsi', bytes=512 * 1024**2)
        second = first | {'serial': 'second'}
        gpt = first | {'serial': 'third', 'partition_uuid': '10203040-5060-4708-8090-a0b0c0d0e0f0'}
        with patch('lurker_lab.suites.openbsd.openbsd_crypto_disk_case.OpenBSDSoftraidDiskCase') as worker:
            for backend, expected in (('softraid', [second]), ('raid1c', [second, first])):
                recipe = next(r for k, r in self.devices.items() if f'/{backend}/ufs2/' in k)
                self.admit(recipe, [gpt, second, first])
                self.assertEqual(worker.call_args.args[-2:], (expected, backend))

    def test_changed_disk_or_mirror_stops_the_command_before_credentials(self):
        worker = OpenBSDSoftraidDiskCase.__new__(OpenBSDSoftraidDiskCase)
        worker.case = Mock()
        worker.initial_descriptors = []
        worker.assigned = [{'source': '/dev/sd2c', 'serial': 'first'}]
        worker.observe_idle = Mock(return_value={
            'assigned': [{'source': '/dev/sd2c', 'serial': 'different'}], 'descriptors': []})
        worker.backend = 'softraid'
        for label in ('create', 'write', 'append', 'verify'):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'changed before'):
                worker.terminal(label, [], b'')
            worker.observe_idle.assert_called_with(label + '-before-command')
        worker.backend = 'raid1c'
        worker.assigned.append({'source': '/dev/sd3c', 'serial': 'second'})
        worker.descriptor = {'sha256': 'known'}
        worker.mirror_native = Mock(return_value={'assigned': worker.assigned, 'descriptor': {'sha256': 'different'}})
        with self.assertRaisesRegex(ValueError, 'changed before'):
            worker.terminal('append', [], b'')
        worker.mirror_native.assert_called_once_with('append-before-command', 'descriptor', baseline=[])
        worker.case.private_terminal_operation.assert_not_called()
