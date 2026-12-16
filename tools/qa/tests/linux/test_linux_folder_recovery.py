import signal
import unittest

from lurker_lab.suites.linux.linux_folder_recovery import PAYLOAD_DIGEST, linux_folder_recovery_recipe, recovery_matches
from lurker_lab.suites.worker import required_capabilities, required_tools


class LinuxFolderRecoveryTests(unittest.TestCase):
    def test_recovery_requires_native_fuse_and_the_installed_candidate(self):
        recipe = linux_folder_recovery_recipe('debian', 'cryfs')
        self.assertEqual(required_capabilities(recipe), {'fuse.device-access'})
        self.assertEqual(required_tools(recipe), {'python'})
        self.assertEqual(recipe['artifact_kind'], 'installed')
        self.assertEqual(recipe['requires'][0].split('/')[:2], ['debian', 'B05'])

    def test_receipt_requires_a_fixed_payload_and_a_verified_failed_close(self):
        product, cli = '2' * 40, '3' * 64
        report = {'status': 'passed', 'backend': 'cryfs', 'os': 'Linux', 'kernel': '6.12',
                  'source_commit': product, 'cli_sha256': cli, 'committed_sha256': PAYLOAD_DIGEST,
                  'fsync_complete': True, 'wal': 'FULL/uncheckpointed-before-kill', 'repair': False,
                  'killed': {'pid': 900, 'uid': 1001, 'birth': '105', 'signal': 'SIGKILL', 'pidfd': True},
                  'normal_close_exit': 1, 'unclean_close_reported': True, 'backend_terminal_result': 'signaled',
                  'backend_exit_evidence': '/tmp/lurker-folders-1001/failed-session-abc',
                  'backend_exit_signal': signal.SIGKILL}
        inputs = ('cryfs', 1001, '6.12', product, cli)
        self.assertTrue(recovery_matches(report, *inputs))
        for change in ({'normal_close_exit': 0}, {'committed_sha256': '0' * 64}, {'backend_exit_signal': 0},
                       {'backend_exit_evidence': '/tmp/lurker-folders-500/failed-session-abc'},
                       {'killed': report['killed'] | {'birth': '0'}}):
            with self.subTest(change=change):
                self.assertFalse(recovery_matches(report | change, *inputs))
        without_terminal = report | {'backend_terminal_result': 'unavailable'}
        without_terminal.pop('backend_exit_signal')
        self.assertTrue(recovery_matches(without_terminal, *inputs))
