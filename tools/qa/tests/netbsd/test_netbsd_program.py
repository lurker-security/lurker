import ast
import json
import platform
import subprocess
import unittest

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.netbsd.netbsd_guard import administrator_python
from lurker_lab.suites.netbsd.netbsd_program import AUDITOR_SOURCE
from netbsd import test_netbsd_package as fixtures


class NetbsdFixedProgramControls(unittest.TestCase):
    def test_fixed_program_has_only_standard_library_imports(self):
        tree = ast.parse(AUDITOR_SOURCE)
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports.update(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        self.assertEqual(imports, {'hashlib', 'json', 'platform', 're', 'stat', 'tarfile', 'pathlib', 'ctypes',
                                   'os', 'pwd', 'tempfile', 'subprocess', 'time', 'datetime'})


@unittest.skipUnless(platform.system() == 'NetBSD', 'native NetBSD package and isolated OS Python are required')
class NativeNetbsdFixedProgramControls(unittest.TestCase):
    def test_root_owned_kmem_tools_are_valid_native_inputs_without_changing_their_permissions(self):
        code = AUDITOR_SOURCE + '\nprint(json.dumps([administrator_file(value) for value in ("/usr/bin/pmap","/usr/bin/fstat")]))\n'
        result = subprocess.run([administrator_python(), '-I', '-S', '-B', '-c', code], capture_output=True,
                                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        values = json.loads(result.stdout)
        self.assertEqual([value[0] for value in values], ['/usr/bin/pmap', '/usr/bin/fstat'])
        self.assertTrue(all(len(value[1]) == 64 for value in values))
        self.assertEqual(result.stderr, b'')

    def test_fixed_program_inspects_native_package_without_site_packages(self):
        native = fixtures.NativeNetbsdPackageControls()
        native.setUp()
        self.addCleanup(native.doCleanups)
        package = native.build()
        request = {'package': str(package), 'sha256': sha256_file(package), 'files': native.files, 'version': '0.1.0',
                   'release': platform.release(), 'architecture': native.architecture, 'pkgtools_version': native.tools, 'dependencies': []}
        code = AUDITOR_SOURCE + '\nimport sys\nr=load_json(sys.stdin.buffer.read(2*1024**2));print(json.dumps(inspect_netbsd(**r)))\n'
        # The Python function deliberately names its expected SHA explicitly.
        request['expected_sha256'] = request.pop('sha256')
        result = subprocess.run([administrator_python(), '-I', '-S', '-B', '-c', code], input=json_bytes(request),
                                capture_output=True, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        value = json.loads(result.stdout)
        self.assertTrue(value['valid'])
        self.assertEqual(value['files'], native.files)
        self.assertEqual(value['sha256'], request['expected_sha256'])
