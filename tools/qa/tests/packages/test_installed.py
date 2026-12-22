from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_lab.suites.packages.installed import installed_candidate, installed_under_lock, private_environment
import test_workspace as fixtures


class InstalledRuntimeTests(unittest.TestCase):
    def test_verified_existing_installation_keeps_the_original_host_lock(self):
        owner = {"token": "picked"}
        self.assertTrue(installed_under_lock({"verified_installation_lock": owner}, owner))
        self.assertFalse(installed_under_lock({"verified_installation_lock": owner}, {"token": "different"}))
        self.assertFalse(installed_under_lock({"package_transaction": {"lock": {}},
                                              "verified_installation_lock": owner}, owner))

    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_runtime_environment_cannot_inherit_build_or_development_overrides(self):
        case = self.fixture.case("S01")
        inputs = SimpleNamespace(environment={"PATH": "/approved/native/path", "USER": "native-user", "RUSTFLAGS": "fixture-build-flags",
                                             "JAVA_HOME": "/developer/java", "CARGO_TARGET_DIR": "/developer/target", "PKG_CONFIG_PATH": "/developer/libraries"})
        environment = private_environment(case, inputs)
        self.assertEqual(set(environment), {"PATH", "USER", "HOME", "TMPDIR"})
        self.assertEqual(environment["PATH"], "/approved/native/path")
        for name in ("HOME", "TMPDIR"):
            path = Path(environment[name])
            self.assertTrue(path.is_relative_to(case.work))
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)

    def test_cli_path_and_inventory_layout_must_describe_the_same_native_package(self):
        case = self.fixture.case("S01")
        installed = {"path": "/usr/lib/lurker/bin/lurker", "layout": "pkg", "sha256": "3" * 64, "files": {}}
        with patch("lurker_lab.suites.packages.installed.observe_files", side_effect=AssertionError("reject layout before observation")):
            with self.assertRaisesRegex(ValueError, "native package layout"):
                installed_candidate(case, {"installed": installed})
        installed["path"] = "/usr/local/bin/lurker"
        with patch("lurker_lab.suites.packages.installed.observe_files", return_value={"bytes_match": True, "admin_owned": True}) as observe:
            self.assertEqual(installed_candidate(case, {"installed": installed}), installed["path"])
            observe.assert_called_once_with({}, layout="pkg")
        self.assertEqual(case.steps[0]["id"], "installed-artifact-match")
        self.assertEqual(case.artifact_sha256, installed["sha256"])

    def test_mac_cli_binds_the_active_transaction_and_observes_the_entire_protected_app(self):
        case = self.fixture.case("S01", host="macos")
        transaction = "c" * 32
        app = "/opt/srv/build/lurker/protected/macos-apps/" + transaction + "/Lurker.app"
        files = {"Contents/MacOS/lurker": {"sha256": "d" * 64, "bytes": 8, "mode": 0o755}}
        state = {"installed": {"path": app + "/Contents/MacOS/lurker", "layout": "macos", "sha256": "e" * 64,
                               "files": files, "transaction": transaction},
                 "candidate": {"sha256": "e" * 64, "files": files},
                 "package_transaction": {"id": transaction, "restored": False}}
        with patch("lurker_lab.suites.packages.installed.trusted_path", side_effect=lambda path, directory=False: path) as trusted, \
             patch("lurker_lab.suites.packages.installed.observe_app_files", return_value={"bytes_match": True, "admin_owned": True}) as observe:
            self.assertEqual(installed_candidate(case, state), state["installed"]["path"])
            self.assertEqual(trusted.call_args_list[0].args, (state["installed"]["path"],))
            self.assertEqual(trusted.call_args_list[1].args, (app, True))
            observe.assert_called_once_with(app, files)

    def test_openbsd_cli_keeps_its_native_readonly_payload_layout(self):
        case = self.fixture.case('S01', host='openbsd')
        installed = {'path': '/usr/local/bin/lurker', 'layout': 'openbsd', 'sha256': '3'*64, 'files': {}}
        with patch('lurker_lab.suites.packages.installed.observe_files', return_value={'bytes_match': True, 'admin_owned': True}) as observe:
            self.assertEqual(installed_candidate(case, {'installed': installed}), '/usr/local/bin/lurker')
            observe.assert_called_once_with({}, layout='openbsd')
        self.assertEqual(case.artifact_sha256, installed['sha256'])

    def test_mac_cli_refuses_restored_or_mismatched_transactions_before_file_access(self):
        case = self.fixture.case("S01", host="macos")
        transaction = "a" * 32
        installed = {"layout": "macos", "transaction": transaction, "sha256": "b" * 64, "files": {},
                     "path": "/opt/srv/build/lurker/protected/macos-apps/" + transaction + "/Lurker.app/Contents/MacOS/lurker"}
        for owner in ({}, {"id": "c" * 32, "restored": False}, {"id": transaction, "restored": True}):
            with self.subTest(owner=owner), patch("lurker_lab.suites.packages.installed.trusted_path", side_effect=AssertionError("must not observe")):
                with self.assertRaisesRegex(ValueError, "active native package transaction"):
                    installed_candidate(case, {"installed": installed, "package_transaction": owner})
