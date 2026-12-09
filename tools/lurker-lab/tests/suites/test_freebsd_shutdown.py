from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from lurker_lab.suites.freebsd_shutdown import FIXTURE_ROOT, exercise, run_shutdown
from lurker_lab.suites.payload_spec import payload_expectations


class FreeBSDShutdownConsoleTests(unittest.TestCase):
    def fixture(self, remaining=60_000):
        native = Mock(candidate='a' * 64)
        closed = {'status': 'closed'}
        record = {'files': payload_expectations('verify')}
        native.payload.side_effect = ({'files': payload_expectations('write')}, record, record)
        native.cohort.side_effect = (closed, {'status': 'ready'},
                                     {'status': 'ready', 'guest': {'cli_sha256': native.candidate},
                                      'watchdog_remaining_ms': remaining},
                                     {'status': 'ready-to-reopen'}, closed, {'status': 'retired'})
        return native, record

    def test_reboot_occurs_with_the_original_image_open_after_append_and_rehearsal(self):
        native, appended = self.fixture()
        boot = Mock(return_value={'status': 'verified'})
        native.attach_mock(boot, 'reboot')
        secret = b'only provided to create and mount'
        observed = exercise(native, boot, secret, 45)
        self.assertEqual(observed['files'], payload_expectations('verify'))
        self.assertEqual(observed['cleanup'], 'clean')
        self.assertEqual(native.mock_calls, [
            call.cli('create', 'create', secret), call.cli('open-write', 'mount', secret), call.payload('write'),
            call.cli('close-write', 'unmount'), call.cohort('write-released', '--closed'),
            call.cli('open-append', 'mount', secret), call.payload('append'), call.cohort('measure', '--measure'),
            call.cli('open-reboot', 'mount', secret), call.cohort('ready', '--rehearsal', '-', input_record={'status': 'ready'}),
            call.reboot(), call.cohort('after-reboot', '--after-reboot', '-',
                                      input_record={'status': 'ready', 'guest': {'cli_sha256': native.candidate},
                                                    'watchdog_remaining_ms': 60_000}),
            call.cli('open-verify', 'mount', secret), call.payload('verify', appended), call.cli('close-verify', 'unmount'),
            call.cohort('verify-released', '--closed'), call.cohort('retire', '--retire', '-', input_record={'status': 'closed'}),
        ])

    def test_insufficient_watchdog_budget_never_requests_reboot(self):
        native, _ = self.fixture(29_999)
        boot = Mock()
        with self.assertRaisesRegex(ValueError, 'insufficient remaining time'):
            exercise(native, boot, b'test credential', 30)
        boot.assert_not_called()
        self.assertEqual(native.cli.call_args.args[:2], ('open-reboot', 'mount'))

    def test_unassigned_guest_and_paths_outside_fixture_stop_before_ssh(self):
        target = FIXTURE_ROOT / 'assigned' / 'mount'
        host = SimpleNamespace(id='freebsd', reboot_guest=False)
        site = SimpleNamespace(selected=lambda _: [host])
        with patch('lurker_lab.suites.freebsd_shutdown.SSH') as ssh:
            with self.assertRaisesRegex(ValueError, 'assigned disposable guest'):
                run_shutdown(site, target, 'a' * 64, 'b' * 40, 30)
            host.reboot_guest = True
            with self.assertRaisesRegex(ValueError, 'assigned mountpoint'):
                run_shutdown(site, Path('/mnt/outside-fixture'), 'a' * 64, 'b' * 40, 30)
            ssh.assert_not_called()
