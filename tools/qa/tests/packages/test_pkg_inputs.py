from pathlib import Path
import platform
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_lab.common.recipes.pkg_inputs import administrator_file, dependency_paths, observe_inputs
from lurker_lab.common.records import sha256_file
import test_workspace as fixtures


class NativeDependencyInputTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_private_user_file_cannot_supply_a_privileged_package_dependency(self):
        path = self.fixture.root / "private-library.so"
        path.write_bytes(b"fixture")
        with self.assertRaisesRegex(ValueError, "administrator-controlled"):
            administrator_file(path)
        with self.assertRaisesRegex(ValueError, "must be absolute"):
            administrator_file("relative-library.so")

    def test_dependency_bytes_must_equal_the_verified_stage_observation(self):
        path = Path("/bin/sh").resolve()
        self.assertEqual(administrator_file(path, sha256_file(path)), (str(path), sha256_file(path)))
        with self.assertRaisesRegex(ValueError, "differs from verified staging"):
            administrator_file(path, "0" * 64)

    def test_linux_manifest_cannot_supply_bsd_package_dependencies(self):
        with self.assertRaisesRegex(ValueError, "staged BSD platform"):
            dependency_paths({"os": "Linux"}, "FreeBSD")

    def test_fixed_native_queries_bind_package_origins_versions_and_abi(self):
        case = self.fixture.case("B05")
        values = iter(["FreeBSD:15:amd64", "freebsd:15:x86:64", "1501000", "sudo-1.9.17", "sudo\t1.9.17\tsecurity/sudo"])
        calls = []
        def operation(label, argv, *args, **kwargs):
            calls.append(argv)
            log = case.work / (label + ".log")
            log.write_text(next(values) + "\n")
            return {"exit": 0, "retained": False, "log": str(log)}
        with patch("lurker_lab.common.recipes.pkg_inputs.dependency_paths", return_value={"/usr/local/bin/sudo": "a" * 64}), \
             patch.object(case, "operation", side_effect=operation):
            result = observe_inputs(case, self.fixture.inputs, SimpleNamespace(system="FreeBSD"), {"selected_backends": []})
        self.assertEqual(result["dependencies"], {"sudo": {"version": "1.9.17", "origin": "security/sudo"}})
        self.assertEqual(calls[-1], ["/usr/local/sbin/pkg", "query", "%n\t%v\t%o", "sudo-1.9.17"])
        self.assertEqual(result["paths"]["/usr/local/bin/sudo"]["owner"], "sudo")

    @unittest.skipUnless(platform.system() in {"FreeBSD", "DragonFly"}, "native BSD package dependencies are required")
    def test_real_native_desktop_dependencies_have_package_owners_and_versions(self):
        case = self.fixture.case("B05")
        manifest = {"os": platform.system(), "selected_backends": [], "native_dependencies": [], "host_tools": {}}
        result = observe_inputs(case, self.fixture.inputs, SimpleNamespace(system=platform.system()), manifest)
        self.assertIn("sudo", result["dependencies"])
        self.assertTrue(all(record["sha256"] and record["owner"] for record in result["paths"].values()))
        self.assertTrue(result["abi"].lower().startswith(platform.system().lower() + ":"))
