import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_bytes, atomic_json
from lurker_lab.common.ssh import Identity
from lurker_lab.suites.freebsd_shutdown import V10_KEY
from lurker_lab.suites.payload_spec import payload_expectations
from lurker_lab.suites.round_reboot import FIXTURE_ROOT, run_reboot_case


class RoundRebootTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.local = self.root / 'launch/freebsd/reboot'
        self.local.mkdir(parents=True, mode=0o700)
        self.job = Path('/private/native/job')
        self.host = SimpleNamespace(id='freebsd')
        before = Identity('freebsd', 'FreeBSD', 'amd64', '15.1-RELEASE', None, None, 1001,
                          '/home/test', '1' * 64, 'original boot', '/usr/local/bin/sudo')
        self.request = {'identity': before.record(), 'round': 'original-round', 'token': '2' * 32,
                        'tools_path': '/private/native/tools.zip', 'tools_sha256': '3' * 64}
        self.boot = {'status': 'verified', 'after': before.record() | {'boot': 'new boot'}}
        prefix = hashlib.sha256(V10_KEY.encode()).hexdigest()
        self.checkpoint = {'case_key': V10_KEY, 'request': {'target': str(FIXTURE_ROOT / 'assigned/mount'),
                                       'payloads': str(self.job / 'cases' / prefix / 'storage-inputs'),
                                       'cli_sha256': '4' * 64}}
        self.intent = {'probe': 'original native probe', 'ready': {'status': 'ready'},
                       'append': {'files': payload_expectations('append')}}
        atomic_json(self.local / 'boot-intent.json', self.intent)
        atomic_bytes(self.local / 'credential', b'original credential')

    def run_case(self):
        return run_reboot_case(self.root, None, self.host, self.request, self.job, self.checkpoint)

    @patch('lurker_lab.suites.round_reboot.exercise')
    @patch('lurker_lab.suites.round_reboot.verify_shutdown')
    @patch('lurker_lab.suites.round_reboot.reboot_and_observe')
    @patch('lurker_lab.suites.round_reboot.NativeShutdown')
    def test_saved_intent_observes_one_reboot_and_reuses_the_completed_readback(self, native, boot, verify, exercise):
        native.return_value.archive_sha256 = self.request['tools_sha256']
        boot.return_value = self.boot
        verify.return_value = {'boot': self.boot, 'files': payload_expectations('verify'), 'cleanup': 'clean'}

        first = self.run_case()
        self.assertEqual(first['status'], 'PASS')
        self.assertEqual(self.run_case(), first)
        boot.assert_called_once_with(native.return_value, self.host, self.intent['probe'], launch=False, handoff=True)
        verify.assert_called_once_with(native.return_value, b'original credential', self.intent['ready'],
                                       self.intent['append'], self.boot)
        exercise.assert_not_called()
        self.assertFalse((self.local / 'credential').exists())

    @patch('lurker_lab.suites.round_reboot.exercise')
    @patch('lurker_lab.suites.round_reboot.verify_shutdown')
    @patch('lurker_lab.suites.round_reboot.reboot_and_observe')
    @patch('lurker_lab.suites.round_reboot.NativeShutdown')
    def test_uncertain_readback_keeps_the_fixture_and_does_not_repeat_storage(self, native, boot, verify, exercise):
        native.return_value.archive_sha256 = self.request['tools_sha256']
        atomic_json(self.local / 'readback-started.json', self.boot)

        result = self.run_case()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(result['boot'], self.boot)
        self.assertIn('readback already started', result['reason'])
        self.assertTrue((self.local / 'credential').exists())
        boot.assert_not_called()
        verify.assert_not_called()
        exercise.assert_not_called()
