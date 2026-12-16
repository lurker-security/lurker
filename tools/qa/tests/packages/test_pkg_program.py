import json
from pathlib import Path
import platform
import subprocess
from unittest.mock import patch
import unittest

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.packages.pkg_program import AUDITOR_SOURCE, administrator_python
from packages import test_pkg_build as fixtures


class FixedProgramTests(unittest.TestCase):
    def test_fixed_verifier_has_no_product_or_user_package_import(self):
        import ast
        tree = ast.parse(AUDITOR_SOURCE)
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports.update(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        self.assertEqual(imports, {"hashlib", "io", "json", "re", "stat", "tarfile", "pathlib"})

    def test_user_owned_python_cannot_be_selected_for_administrator_execution(self):
        with patch.object(Path, "exists", return_value=True), \
             patch("lurker_lab.suites.packages.pkg_program.administrator_file", side_effect=ValueError("unsafe administrator path")):
            with self.assertRaisesRegex(ValueError, "unsafe administrator path"):
                administrator_python()


@unittest.skipUnless(platform.system() in {"FreeBSD", "DragonFly"}, "native BSD administrator Python is required")
class NativeFixedProgramTests(unittest.TestCase):
    def test_native_os_python_inspects_the_complete_fixture_without_site_packages(self):
        fixture = fixtures.NativePkgBuilderTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        subprocess.run(fixture.create_argv, capture_output=True, timeout=30, check=True)
        request = {"package": str(fixture.seed), "sha256": sha256_file(fixture.seed), "files": fixture.expected,
                   "version": "0.1.0", "abi": fixture.abi, "altabi": fixture.altabi, "system": platform.system(),
                   "osreldate": fixture.release, "dependencies": {}}
        code = AUDITOR_SOURCE + "\nimport sys\nr=load_json(sys.stdin.buffer.read(2*1024**2));print(json.dumps(inspect_pkg(r['package'],r['sha256'],r['files'],r['version'],r['abi'],r['altabi'],r['system'],r['osreldate'],r['dependencies'])))\n"
        result = subprocess.run([administrator_python(), "-I", "-S", "-B", "-c", code], input=json_bytes(request), capture_output=True,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        value = json.loads(result.stdout)
        self.assertTrue(value["valid"])
        self.assertEqual(value["files"], fixture.expected)
