from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_lab.suites.installed import installed_candidate, private_environment
import test_workspace as fixtures


class InstalledRuntimeTests(unittest.TestCase):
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
        with patch("lurker_lab.suites.installed.observe_files", side_effect=AssertionError("reject layout before observation")):
            with self.assertRaisesRegex(ValueError, "native package layout"):
                installed_candidate(case, {"installed": installed})
        installed["path"] = "/usr/local/bin/lurker"
        with patch("lurker_lab.suites.installed.observe_files", return_value={"bytes_match": True, "admin_owned": True}) as observe:
            self.assertEqual(installed_candidate(case, {"installed": installed}), installed["path"])
            observe.assert_called_once_with({}, layout="pkg")
        self.assertEqual(case.steps[0]["id"], "installed-artifact-match")
        self.assertEqual(case.artifact_sha256, installed["sha256"])
