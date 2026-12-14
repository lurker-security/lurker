from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from lurker_lab.common.records import atomic_bytes, atomic_json, sha256_file
from lurker_lab.common.ssh import Identity
from lurker_lab.common.guest_reboot import owner_record
from lurker_lab.suites.freebsd_shutdown import FIXTURE_ROOT, exercise, resume_shutdown, run_shutdown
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
        ready = {'status': 'ready', 'guest': {'cli_sha256': native.candidate}, 'watchdog_remaining_ms': 60_000}
        self.assertEqual(observed['files'], payload_expectations('verify'))
        self.assertEqual(observed['cleanup'], 'clean')
        self.assertEqual(native.mock_calls, [
            call.cli('create', 'create', secret), call.cli('open-write', 'mount', secret), call.payload('write'),
            call.cli('close-write', 'unmount'), call.cohort('write-released', '--closed'),
            call.cli('open-append', 'mount', secret), call.payload('append'), call.cohort('measure', '--measure'),
            call.cli('open-reboot', 'mount', secret), call.cohort('ready', '--rehearsal', '-', input_record={'status': 'ready'}),
            call.reboot(ready, appended), call.cohort('after-reboot', '--after-reboot', '-', input_record=ready),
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
            host.allow_disruptive_tests = False
            with self.assertRaisesRegex(ValueError, 'allow_disruptive_tests'):
                run_shutdown(site, target, 'a' * 64, 'b' * 40, 30)
            host.allow_disruptive_tests = True
            with self.assertRaisesRegex(ValueError, 'assigned mountpoint'):
                run_shutdown(site, Path('/mnt/outside-fixture'), 'a' * 64, 'b' * 40, 30)
            ssh.assert_not_called()

    def test_resume_observes_the_original_reboot_and_verifies_once(self):
        self.check_resume({'site_sha256': 'f' * 64}, '/native/work')

    def test_resume_uses_original_work_root_after_site_edits(self):
        self.check_resume({'work_root': '/original/work'}, '/original/work')

    def check_resume(self, saved, expected_root):
        with TemporaryDirectory() as tmp:
            operation = '20261212T000000Z-a1b2c3d4'
            host = SimpleNamespace(id='freebsd', reboot_guest=True, allow_disruptive_tests=True,
                                   resolved_roots=lambda _: {'work_root': '/native/work'})
            site = SimpleNamespace(selected=lambda _: [host], output_root=Path(tmp), sha256='a' * 64)
            before = Identity('freebsd', 'FreeBSD', 'amd64', '15.1-RELEASE', None, None, 1001,
                              '/home/test', '1' * 64, 'old boot', '/usr/local/bin/sudo')
            after = Identity(**(before.record() | {'boot': 'new boot'}))
            local = site.output_root / 'freebsd-shutdown' / operation
            local.mkdir(parents=True, mode=0o700)
            archive = local / 'tools.zip'
            atomic_bytes(archive, b'frozen tools')
            manifest = {**saved, 'operation': operation, 'before': before.record(),
                        'case': 'V10', 'mountpoint': str(FIXTURE_ROOT / 'assigned/mount'),
                        'cli_sha256': 'b' * 64, 'tools_sha256': sha256_file(archive)}
            atomic_json(local / 'manifest.json', manifest)
            owner = owner_record(before, '2' * 32, operation)
            atomic_json(local / 'owner.json', owner)
            atomic_json(local / 'reboot-checkpoint.json', {'manifest_sha256': sha256_file(local / 'manifest.json'),
                        'native_probe': 'original probe', 'ready': {'status': 'ready'}, 'append': {'files': {}}})
            atomic_bytes(local / 'credential', b'original credential')
            verified_boot = {'status': 'verified', 'after': after.record()}
            machine_lock = Mock()
            machine_lock.inspect.side_effect = (owner, owner, None, None, None)
            with patch('lurker_lab.suites.freebsd_shutdown.SSH'), \
                 patch('lurker_lab.suites.freebsd_shutdown.identify', return_value=after), \
                 patch('lurker_lab.suites.freebsd_shutdown.HostLock', return_value=machine_lock), \
                 patch('lurker_lab.suites.freebsd_shutdown.NativeShutdown') as native, \
                 patch('lurker_lab.suites.freebsd_shutdown.reboot_and_observe', return_value=verified_boot) as reboot, \
                 patch('lurker_lab.suites.freebsd_shutdown.verify_shutdown',
                       return_value={'boot': verified_boot, 'files': payload_expectations('verify'),
                                     'cleanup': 'clean'}) as verify:
                result = resume_shutdown(site, operation)
                self.assertEqual(resume_shutdown(site, operation), result)
                with self.assertRaisesRegex(ValueError, 'already started'):
                    (local / 'verified.json').unlink()
                    resume_shutdown(site, operation)
            native.assert_called_once()
            self.assertEqual(native.call_args.args[3], Path(expected_root) / 'freebsd-shutdown' / operation)
            native.return_value.use_archive.assert_called_once_with(archive)
            reboot.assert_called_once_with(native.return_value, host, 'original probe', launch=False, handoff=False)
            verify.assert_called_once_with(native.return_value, b'original credential', {'status': 'ready'},
                                           {'files': {}}, verified_boot)
            machine_lock.release.assert_called_once()
            self.assertEqual(result['status'], 'PASS')
            self.assertFalse(result['lock_retained'])
            self.assertFalse((local / 'credential').exists())
