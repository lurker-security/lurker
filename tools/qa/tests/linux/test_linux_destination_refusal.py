import fcntl
import os
from pathlib import Path
import platform
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.file_crypto.file_objects import object_snapshot, same_protected_object
from lurker_lab.suites.linux.linux_directory_refusal import linux_directory_refusal_recipe
from lurker_lab.suites.linux.linux_preferences import LinuxPreferences
from lurker_lab.suites.linux.linux_destination_recipe import linux_destination_recipe
from lurker_lab.suites.linux.linux_destination_refusal import SENTINEL, linux_destination_refusal, original_lease_released
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.planning.qualification_scope import refusal_scope_keys


class DestinationScopeControls(unittest.TestCase):
    def test_linux_create_refusal_selection_matches_the_required_scope(self):
        registry = {host: supported_operations(host) for host in LINUX}
        catalog, rows = development_catalog(sorted(LINUX), "a" * 64, registry, suite="linux-create-refusal")
        self.assertEqual(catalog["kind"], "create-refusal-pilot")
        planned = {row["key"] for row in rows if row["id"] == "V07"}
        expected = {key for host in LINUX for key in refusal_scope_keys(host) if "/V07/" in key}
        self.assertEqual(len(planned), 6 * len(LINUX))
        self.assertEqual(planned, expected)

    def test_directory_create_refusal_compares_the_protected_file_and_directory(self):
        with tempfile.TemporaryDirectory() as root:
            backing = Path(root)
            case = Mock(work=backing, retained=[], recipe=linux_directory_refusal_recipe('debian', 'cryfs'))
            fixture = LinuxPreferences.__new__(LinuxPreferences)
            fixture.case, fixture.identity = case, SimpleNamespace(uid=os.getuid())
            fixture.backing = {'directory': {'path': root, 'device': backing.stat().st_dev}}
            fixture.cli = '/usr/lib/lurker/bin/lurker'
            fixture.backend, fixture.point = 'cryfs', backing / 'mount'
            fixture.inputs, fixture.environment = object(), {}
            fixture.backing_action = Mock(return_value=fixture.backing)
            fixture.session_remains = Mock(return_value=False)
            fixture.adapter = Mock()
            fixture.adapter.mount_present.return_value = False

            def terminal(_label, argv, _cwd, _environment, _inputs, prompts, credentials, timeout_seconds):
                self.assertEqual(argv[1:4], ['create', '--method', 'cryfs'])
                self.assertEqual((prompts, credentials), ([], []))
                (Path(argv[4]) / 'protected-content').write_bytes(b'changed contents')
                return {'exit': 1, 'diagnostics': {'existing-destination': True}}

            case.private_terminal_operation.side_effect = terminal
            with patch('lurker_lab.suites.directories.directory_preferences.terminal_check'):
                fixture.exercise_destination_refusal()
            case.check.assert_any_call('fixture-ready', True)
            case.check.assert_any_call('destination-unchanged', False)


@unittest.skipUnless(platform.system() == "Linux" and os.getuid() > 0, "requires a Linux login account")
class DestinationRefusalControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.identity = SimpleNamespace(host_id="debian", system="Linux", uid=os.getuid())
        self.inputs = SimpleNamespace(environment={"PATH": "/usr/bin:/bin"})
        self.inventory = {"valid": True, "mounts": [], "devices": []}
        self.binary = "/usr/lib/lurker/bin/lurker"
        module = "lurker_lab.suites.linux.linux_destination_refusal."
        self.enterContext(patch('lurker_lab.suites.linux.linux_create_policy.userspace_directory',
                                return_value=self.work / 'runtime'))
        self.enterContext(patch(module + "capture_storage", return_value=(None, self.inventory)))
        self.enterContext(patch(module + "installed_candidate", side_effect=self.installed))
        self.enterContext(patch(module + "installed_package_unchanged",
                                return_value={"bytes_match": True, "admin_owned": True}))

    def installed(self, current, _state):
        current.check("installed-artifact-match", True)
        return self.binary

    def case(self, backend, privilege):
        recipe = linux_destination_recipe("debian", backend, privilege)
        case = Mock(work=self.work, recipe=recipe, planned={"key": recipe["key"]}, retained=[], status="PASS")
        def check(_label, passed, **_metadata):
            if passed is False:
                raise CaseFailed()
        case.check.side_effect = check
        case.private_terminal_operation.return_value = {"protocol_valid": True, "status": "completed",
            "argv": [], "exit": 1, "duration_ms": 1, "published_log": "logs/private.txt",
            "diagnostics": {"existing-destination": True}}
        return case

    def test_login_user_route_withholds_password_and_retires_the_clean_fixture(self):
        case = self.case("veracrypt", "login-user")
        linux_destination_refusal(case, self.inputs, self.identity, {})
        _, argv, _, _, _, prompts, credentials = case.private_terminal_operation.call_args.args
        self.assertEqual(argv[:6], [self.binary, "create", "--method", "veracrypt", "--filesystem", "btrfs"])
        self.assertEqual(argv[6:8], ["--mode", "unprivileged"])
        self.assertEqual((prompts, credentials), ([], []))
        self.assertEqual(case.cleanup, "clean")
        self.assertEqual(case.retained, [])
        self.assertFalse((self.work / "payload").exists())

    def test_stale_session_keeps_the_original_destination(self):
        (self.work / 'runtime').mkdir(mode=0o700)
        (self.work / 'runtime/volume-1').mkdir()
        case = self.case("veracrypt", "login-user")
        with self.assertRaises(CaseFailed):
            linux_destination_refusal(case, self.inputs, self.identity, {})
        self.assertEqual(case.cleanup, 'retained')
        self.assertEqual((self.work / 'payload/existing-container').read_bytes(), SENTINEL)

    def test_changed_destination_fails_and_keeps_the_private_fixture(self):
        case = self.case("luks", "mixed")
        result = case.private_terminal_operation.return_value
        def mutate(*args, **_kwargs):
            _, argv, _, _, _, prompts, credentials = args
            self.assertEqual(argv[2], "--method")
            self.assertEqual((prompts, credentials), ([], []))
            self.assertEqual(Path(argv[-2]), self.work / "payload/existing-container")
            Path(argv[-2]).write_bytes(b"replacement")
            return result
        case.private_terminal_operation.side_effect = mutate
        with self.assertRaises(CaseFailed):
            linux_destination_refusal(case, self.inputs, self.identity, {})
        self.assertEqual(case.check.call_args.args, ("destination-unchanged", False))
        self.assertEqual(case.cleanup, "retained")
        self.assertEqual((self.work / "payload/existing-container").read_bytes(), b"replacement")

    def test_live_original_file_lease_prevents_cleanup(self):
        target = self.work / "target"
        target.write_bytes(SENTINEL)
        original = object_snapshot(target)
        with target.open("rb") as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX)
            self.assertFalse(original_lease_released(target, original))
        self.assertTrue(original_lease_released(target, original))

    def test_bsd_refusal_ignores_change_time_and_still_requires_the_original_lease_and_bytes(self):
        target = self.work / 'target'
        target.write_bytes(SENTINEL)
        original = object_snapshot(target) | {'ctime_ns': 1}
        self.assertFalse(original_lease_released(target, original))
        self.assertTrue(original_lease_released(target, original, same_snapshot=same_protected_object))
        with target.open('rb') as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX)
            self.assertFalse(original_lease_released(target, original, same_snapshot=same_protected_object))
        changed = original | {'sha256': '0' * 64}
        self.assertFalse(original_lease_released(target, changed, same_snapshot=same_protected_object))
