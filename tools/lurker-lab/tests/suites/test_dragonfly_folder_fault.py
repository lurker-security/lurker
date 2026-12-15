"""Check archive identity and the two distinct abnormal close outcomes."""

import signal
import unittest
from unittest.mock import patch

from lurker_lab.suites.dragonfly.dragonfly_folder_fault import administrator_fault_source, archived_folder_fault_matches


class DragonFlyFolderFaultTests(unittest.TestCase):
    def setUp(self):
        self.session = {'schema': 1, 'role': 'worker', 'name': 'session-100-1234',
                        'mount': {'fsid': '0123456789ab0123'}, 'worker': {'pid': 109, 'birth': '1796986000:21'},
                        'monitor': {'pid': 108, 'birth': '1796986000:20'}, 'journal': {'device': 3, 'inode': 128}}
        self.result = {'code': None, 'signal': signal.SIGKILL, 'closed_ack': False}

    def test_keeps_worker_signal_and_missing_monitor_result_distinct(self):
        sent = self.session | {'signal': signal.SIGKILL, 'exited': True}
        archived = self.session | {'released': True, 'terminal': self.result}
        self.assertTrue(archived_folder_fault_matches(sent, archived))
        self.assertFalse(archived_folder_fault_matches(sent, archived | {'terminal': None}))
        monitor_lost = sent | {'role': 'monitor'}
        monitor_archive = archived | {'role': 'monitor', 'terminal': None}
        self.assertTrue(archived_folder_fault_matches(monitor_lost, monitor_archive))
        self.assertFalse(archived_folder_fault_matches(monitor_lost, monitor_archive | {'terminal': self.result}))

    def test_requires_the_same_archive_directory_and_both_process_births(self):
        sent = self.session | {'signal': signal.SIGKILL, 'exited': True}
        archive = self.session | {'released': True, 'terminal': self.result}
        for changed in ({'released': False}, {'journal': {'device': 3, 'inode': 129}},
                        {'worker': {'pid': 109, 'birth': '1796986000:22'}},
                        {'monitor': {'pid': 108, 'birth': '1796986000:23'}}):
            with self.subTest(changed=changed):
                self.assertFalse(archived_folder_fault_matches(sent, archive | changed))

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
