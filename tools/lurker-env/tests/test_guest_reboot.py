import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from lurker_env.common.inventory import load_site
from lurker_env.common.transport.guest_reboot import (
    CONFIRM_HANDOFF,
    HANDOFF_REBOOT,
    HANDOFF_SCRIPTS,
    LINUX_CONFIRM_HANDOFF,
    LINUX_HANDOFF_REBOOT,
    LINUX_ROOT_HANDOFF_REBOOT,
    PREFLIGHT,
    REBOOT,
    ROOT_HANDOFF_REBOOT,
    ROOT_REBOOT,
    confirm_locked_handoff,
    launch_locked_reboot,
    observe_new_boot,
    owner_record,
)
from lurker_env.common.transport.ssh import Identity
from lurker_env.environment.guest_reboot import run


class GuestRebootTests(unittest.TestCase):
    def test_generated_reboot_programs_have_valid_native_posix_shell_syntax(self):
        for script in (PREFLIGHT, REBOOT, ROOT_REBOOT, ROOT_HANDOFF_REBOOT, HANDOFF_REBOOT, CONFIRM_HANDOFF,
                       LINUX_ROOT_HANDOFF_REBOOT, LINUX_HANDOFF_REBOOT, LINUX_CONFIRM_HANDOFF,
                       *(script for scripts in HANDOFF_SCRIPTS.values() for script in scripts)):
            result = subprocess.run(["/bin/sh", "-n"], input=script, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def fixture(self, temporary):
        host = replace(load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml").hosts["archlinux"], allow_reboot=True)
        site = SimpleNamespace(roots={"setup_root": Path(temporary) / "environment"}, sha256="inventory")
        before = Identity(host.id, "Linux", "x86_64", "old-kernel", "arch", "", 1401, "/home/tester", "machine", "boot-1", "/usr/bin/sudo")
        return site, host, before

    def test_verified_new_boot_releases_only_the_original_lock_and_can_be_collected_again(self):
        with tempfile.TemporaryDirectory() as temporary:
            site, host, before = self.fixture(temporary)
            after = replace(before, boot="boot-2", release="7.3.7-arch1-1")
            locks = {}
            def make_lock(transport, identity, token, operation):
                lock = Mock()
                owner = owner_record(identity, token, operation)
                lock.inspect.side_effect = lambda: locks.get(operation)
                lock.acquire.side_effect = lambda: locks.setdefault(operation, owner)
                lock.release.side_effect = lambda: locks.pop(operation)
                return lock
            with patch("lurker_env.environment.guest_reboot.SSH"), \
                 patch("lurker_env.environment.guest_reboot.capture", return_value="native-fixture"), \
                 patch("lurker_env.environment.guest_reboot.HostLock", side_effect=make_lock), \
                 patch("lurker_env.environment.guest_reboot.tools_identity", return_value={"commit": "a" * 40}), \
                 patch("lurker_env.common.transport.guest_reboot.identify", return_value=after), \
                 patch("lurker_env.common.transport.guest_reboot.observe", return_value={"status": "running"}) as launch:
                result = run(site, host, before, expected_release=after.release)
                self.assertEqual(result["status"], "ready")
                self.assertFalse(result["lock_retained"])
                root = site.roots["setup_root"]
                for path in (root, root / "reboot", root / "reboot" / result["operation"]):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                again = run(site, host, after, resume=result["operation"])
                self.assertEqual(again["status"], "ready")
                self.assertEqual(launch.call_count, 1)

    def test_reboot_preflight_receives_the_verified_native_sudo_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            site, host, before = self.fixture(temporary)
            transport, lock = Mock(), Mock()
            lock.inspect.return_value = {'operation': 'foreign'}
            with patch('lurker_env.environment.guest_reboot.SSH', return_value=transport), \
                    patch('lurker_env.environment.guest_reboot.capture', return_value='native-fixture'), \
                    patch('lurker_env.environment.guest_reboot.HostLock', return_value=lock), \
                    patch('lurker_env.environment.guest_reboot.tools_identity', return_value={'commit': 'a'*40}):
                result = run(site, host, before, expected_release='7.3.7')
                self.assertEqual(result['status'], 'blocked')
                transport.shell.assert_called_once_with(PREFLIGHT, [before.system, '7.3.7', before.sudo])
                lock.acquire.assert_not_called()

    def test_unexpected_kernel_keeps_the_lock_and_resume_does_not_reboot_again(self):
        with tempfile.TemporaryDirectory() as temporary:
            site, host, before = self.fixture(temporary)
            after = replace(before, boot="boot-2", release="wrong-kernel")
            lock = Mock()
            def make_lock(transport, identity, token, operation):
                lock.inspect.return_value = owner_record(identity, token, operation)
                return lock
            with patch("lurker_env.environment.guest_reboot.SSH"), \
                 patch("lurker_env.environment.guest_reboot.capture", return_value="native-fixture"), \
                 patch("lurker_env.environment.guest_reboot.HostLock", side_effect=make_lock), \
                 patch("lurker_env.environment.guest_reboot.tools_identity", return_value={"commit": "a" * 40}), \
                 patch("lurker_env.common.transport.guest_reboot.identify", return_value=after), \
                 patch("lurker_env.common.transport.guest_reboot.observe", return_value={"status": "running"}) as launch:
                result = run(site, host, before, expected_release="7.3.7-arch1-1")
                self.assertEqual(result["status"], "blocked")
                again = run(site, host, after, resume=result["operation"])
                self.assertEqual(again["status"], "blocked")
                self.assertEqual(launch.call_count, 1)
                lock.release.assert_not_called()

    def test_unassigned_guests_and_macos_are_rejected_before_any_connection(self):
        with tempfile.TemporaryDirectory() as temporary:
            site, host, before = self.fixture(temporary)
            for target, identity in ((replace(host, allow_reboot=False), before),
                                     (replace(host, platform="macos"), replace(before, system="Darwin"))):
                with self.subTest(target=target.id), patch("lurker_env.environment.guest_reboot.SSH") as ssh:
                    with self.assertRaisesRegex(ValueError, "assigned disposable guest"):
                        run(site, target, identity, expected_release="7.3.7")
                    ssh.assert_not_called()

    def test_timed_out_observation_reuses_the_same_persistent_claim_after_reconnection(self):
        with tempfile.TemporaryDirectory() as temporary:
            site, host, before = self.fixture(temporary)
            after = replace(before, boot="boot-2", release="7.3.7-arch1-1")
            owner = None
            lock = Mock()
            def make_lock(transport, identity, token, operation):
                nonlocal owner
                expected = owner_record(identity, token, operation)
                lock.inspect.side_effect = lambda: owner
                def acquire():
                    nonlocal owner
                    owner = expected
                lock.acquire.side_effect = acquire
                return lock
            with patch("lurker_env.environment.guest_reboot.SSH"), \
                 patch("lurker_env.environment.guest_reboot.capture", return_value="native-fixture"), \
                 patch("lurker_env.environment.guest_reboot.HostLock", side_effect=make_lock), \
                 patch("lurker_env.environment.guest_reboot.tools_identity", return_value={"commit": "a" * 40}), \
                 patch("lurker_env.common.transport.guest_reboot.identify", side_effect=[before, after]), \
                 patch("lurker_env.common.transport.guest_reboot.observe", return_value={"status": "running"}) as launch:
                first = run(site, host, before, expected_release=after.release, timeout=0)
                self.assertEqual(first["status"], "blocked")
                lock.release.assert_not_called()
                again = run(site, host, before, resume=first["operation"])
                self.assertEqual(again["status"], "ready")
                self.assertEqual(launch.call_args_list[0], launch.call_args_list[1])

    def test_foreign_lock_is_never_acquired_released_or_rebooted(self):
        with tempfile.TemporaryDirectory() as temporary:
            site, host, before = self.fixture(temporary)
            lock = Mock()
            lock.inspect.return_value = {"operation": "foreign"}
            with patch("lurker_env.environment.guest_reboot.SSH"), \
                 patch("lurker_env.environment.guest_reboot.capture", return_value="native-fixture"), \
                 patch("lurker_env.environment.guest_reboot.HostLock", return_value=lock), \
                 patch("lurker_env.environment.guest_reboot.tools_identity", return_value={"commit": "a" * 40}), \
                 patch("lurker_env.common.transport.guest_reboot.observe") as launch:
                result = run(site, host, before, expected_release="7.3.7-arch1-1")
            self.assertEqual(result["status"], "blocked")
            lock.acquire.assert_not_called()
            lock.release.assert_not_called()
            launch.assert_not_called()

    def test_boot_observer_keeps_the_round_lock_for_post_reboot_checks(self):
        with tempfile.TemporaryDirectory() as temporary:
            _, _, before = self.fixture(temporary)
            after = replace(before, boot="boot-2")
            owner = owner_record(before, '1' * 32, 'qualification-round')
            transport, lock = Mock(), Mock()
            lock.inspect.return_value = owner
            with patch('lurker_env.common.transport.guest_reboot.identify', return_value=after):
                passed = observe_new_boot(transport, before, before.release, lock, owner, timeout=0)
                self.assertEqual(passed['status'], 'verified')
                self.assertEqual(passed['after'], after.record())
                lock.inspect.return_value = owner | {'operation': 'different-round'}
                blocked = observe_new_boot(transport, before, before.release, lock, owner, timeout=0)
                self.assertEqual(blocked['status'], 'blocked')
            lock.acquire.assert_not_called()
            lock.release.assert_not_called()

    def test_handoff_requires_the_original_guest_lock_and_same_kernel(self):
        with tempfile.TemporaryDirectory() as temporary:
            _, linux_host, linux = self.fixture(temporary)
            freebsd = replace(linux, host_id='freebsd', system='FreeBSD', release='15.1-RELEASE')
            native = [(linux_host, linux), (replace(linux_host, id='example', platform='freebsd'), freebsd)]
            for host_id, system in (('netbsd', 'NetBSD'), ('openbsd', 'OpenBSD'), ('dragonflybsd', 'DragonFly')):
                native.append((replace(linux_host, id='example', platform=host_id), replace(linux, host_id=host_id, system=system)))
            for host, before in native:
                with self.subTest(system=before.system):
                    request_script, confirm_script = HANDOFF_SCRIPTS[before.system]
                    for script in (request_script, confirm_script):
                        self.assertIn(f'test "$(uname -s)" = {before.system}', script)
                    after = replace(before, boot='boot-2')
                    owner = owner_record(before, '1' * 32, 'qualification-round')
                    transport, lock = Mock(), Mock()
                    lock.inspect.return_value = owner
                    with patch('lurker_env.common.transport.guest_reboot.observe') as observe:
                        launch_locked_reboot(transport, host, before, lock, owner, 'probe', '/work/reboot', handoff=True)
                        self.assertEqual(observe.call_args.args[3], request_script)
                        self.assertEqual(observe.call_args.args[4][-3:], [before.release, before.boot, before.boot])
                        launch_locked_reboot(transport, host, after, lock, owner, 'probe', '/work/next', handoff=True)
                        self.assertEqual(observe.call_args.args[4][-3:], [before.release, after.boot, before.boot])
                    for invalid in (before, replace(after, release='wrong'), replace(after, machine='wrong')):
                        with self.assertRaisesRegex(ValueError, 'this boot'):
                            confirm_locked_handoff(transport, host, before, lock, owner, invalid)
                    transport.run.assert_not_called()
                    confirm_locked_handoff(transport, host, before, lock, owner, after)
                    self.assertEqual(transport.run.call_args.args[0][4], confirm_script)
                    self.assertEqual(transport.run.call_args.args[0][-3:], [after.boot, before.boot, before.boot])
                    third = replace(after, boot='boot-3')
                    confirm_locked_handoff(transport, host, after, lock, owner, third)
                    self.assertEqual(transport.run.call_args.args[0][-3:], [third.boot, after.boot, before.boot])

    def test_reboot_launch_reuses_only_the_assigned_round_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            _, host, before = self.fixture(temporary)
            owner = owner_record(before, '1' * 32, 'qualification-round')
            transport, lock = Mock(), Mock()
            lock.inspect.return_value = owner
            with patch('lurker_env.common.transport.guest_reboot.observe', return_value={'status': 'running'}) as observe:
                with self.assertRaisesRegex(ValueError, 'assigned disposable guest'):
                    launch_locked_reboot(transport, replace(host, allow_reboot=False), before, lock, owner, 'identity', '/work/reboot')
                with self.assertRaisesRegex(ValueError, 'original operation lock'):
                    launch_locked_reboot(transport, host, before, lock, owner | {'boot': 'foreign'}, 'identity', '/work/reboot')
                lock.inspect.return_value = owner | {'operation': 'other'}
                with self.assertRaisesRegex(ValueError, 'original operation lock'):
                    launch_locked_reboot(transport, host, before, lock, owner, 'identity', '/work/reboot')
                observe.assert_not_called()
                lock.inspect.return_value = owner
                active = launch_locked_reboot(transport, host, before, lock, owner, 'identity', '/work/reboot')
                self.assertEqual(active, {'status': 'running'})
                self.assertEqual(observe.call_args.args[:4], (transport, '/work/reboot', owner['token'], REBOOT))
                self.assertEqual(observe.call_args.kwargs, {'launch': True})
            lock.acquire.assert_not_called()
            lock.release.assert_not_called()


if __name__ == "__main__":
    unittest.main()
