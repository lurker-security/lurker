import ast
import json
import platform
import subprocess
import unittest

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.common.openbsd_guard import administrator_python
from lurker_lab.suites.openbsd.openbsd_program import AUDITOR_SOURCE
from openbsd import test_openbsd_metadata as fixtures


class OpenbsdFixedProgramControls(unittest.TestCase):
    def test_fixed_program_imports_only_the_standard_library(self):
        tree = ast.parse(AUDITOR_SOURCE)
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports.update(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        self.assertEqual(imports, {'base64', 'hashlib', 'json', 'platform', 're', 'stat', 'tarfile', 'pathlib', 'gzip',
                                   'ctypes', 'os', 'pwd', 'tempfile', 'subprocess', 'time', 'datetime'})


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native OpenBSD package and isolated OS Python are required')
class NativeOpenbsdFixedProgramControls(unittest.TestCase):
    def test_complete_native_package_is_audited_without_site_packages_or_product_imports(self):
        native = fixtures.NativeOpenbsdMetadataControls()
        native.setUp()
        self.addCleanup(native.doCleanups)
        package = native.build()
        request = {'package': str(package), 'expected_sha256': sha256_file(package), 'files': native.files, 'version': '0.1.0',
                   'release': platform.release(), 'architecture': platform.machine(), 'dependencies': native.dependencies, 'wantlibs': native.wantlibs}
        code = AUDITOR_SOURCE+'\nimport sys\nr=load_json(sys.stdin.buffer.read(2*1024**2));print(json.dumps(inspect_openbsd(**r)))\n'
        result = subprocess.run([administrator_python(), '-I', '-S', '-B', '-c', code], input=json_bytes(request), capture_output=True,
                                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        value = json.loads(result.stdout)
        self.assertTrue(value['valid'])
        self.assertEqual(value['files'], native.files)
        self.assertEqual(value['sha256'], request['expected_sha256'])

    def test_fixed_program_reads_native_boot_identity_and_protected_package_toolchain(self):
        code = AUDITOR_SOURCE+'\nprint(json.dumps({"boot":boot_identity(),"tools":len(native_toolchain()["files"])}))\n'
        result = subprocess.run([administrator_python(), '-I', '-S', '-B', '-c', code], capture_output=True,
                                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        value = json.loads(result.stdout)
        expected = subprocess.check_output(['/sbin/sysctl', '-n', 'kern.boottime'], text=True).strip()
        self.assertEqual(value['boot'], expected)
        self.assertGreater(value['tools'], 6)
        self.assertEqual(result.stderr, b'')
