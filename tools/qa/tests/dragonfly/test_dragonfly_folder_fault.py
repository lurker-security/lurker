"""Check archive identity and the two distinct abnormal close outcomes."""

import signal
import unittest
from unittest.mock import patch

from lurker_lab.suites.dragonfly.dragonfly_folder_fault import administrator_fault_source, released_folder_fault_matches


class DragonFlyFolderFaultTests(unittest.TestCase):
    def setUp(self):
        self.session = {'schema': 1, 'role': 'worker', 'name': 'session-100-1234',
                        'mount': {'fsid': '0123456789ab0123'}, 'worker': {'pid': 109, 'birth': '1796986000:21'},
                        'monitor': {'pid': 108, 'birth': '1796986000:20'}, 'journal': {'device': 3, 'inode': 128}}

    def test_checks_the_interrupted_role_after_release(self):
        sent = self.session | {'signal': signal.SIGKILL, 'exited': True}
        released = self.session | {'released': True}
        self.assertTrue(released_folder_fault_matches(sent, released))
        monitor_lost = sent | {'role': 'monitor'}
        self.assertFalse(released_folder_fault_matches(monitor_lost, released))
        self.assertTrue(released_folder_fault_matches(monitor_lost, released | {'role': 'monitor'}))

    def test_requires_the_same_runtime_directory_and_both_process_births(self):
        sent = self.session | {'signal': signal.SIGKILL, 'exited': True}
        released = self.session | {'released': True}
        for changed in ({'released': False}, {'journal': {'device': 3, 'inode': 129}},
                        {'worker': {'pid': 109, 'birth': '1796986000:22'}},
                        {'monitor': {'pid': 108, 'birth': '1796986000:23'}}):
            with self.subTest(changed=changed):
                self.assertFalse(released_folder_fault_matches(sent, released | changed))

    def test_rejects_requests_for_a_process_outside_the_fixed_fixture(self):
        invalid = {'schema': 1, 'action': 'interrupt', 'role': 'worker', 'lock': {}, 'backend': 'cryfs',
                   'transaction': 'f' * 32, 'mount': {'source': '/var/run/other/fuse', 'fsid': '0123456789ab0123'},
                   'native_sha256': 'a' * 64}
        source, _, _ = administrator_fault_source().partition('\ntry:\n')
        namespace = {}
        exec(source, namespace)
        with (patch('platform.system', return_value='DragonFly'),
              patch.dict(namespace, {'guard_owner': lambda _: {'uid': 1401}}),
              patch('os.kill') as interrupt):
            with self.assertRaisesRegex(ValueError, 'exact session mount source'):
                namespace['native_folder_fault'](invalid)
        interrupt.assert_not_called()

    def test_native_observer_source_compiles(self):
        compile(administrator_fault_source(), '<dragonfly-folder-fault>', 'exec')
