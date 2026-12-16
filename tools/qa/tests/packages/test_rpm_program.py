import ast
import unittest

from lurker_lab.suites.packages.rpm_prepare import ROOT_PREPARE
from lurker_lab.suites.packages.rpm_mutation import ROOT_MUTATE
from lurker_lab.suites.packages.rpm_program import AUDITOR_SOURCE
from packages import test_rpm_headers as fixtures


class FixedRpmProgramControls(unittest.TestCase):
    def test_root_program_imports_only_the_standard_library_without_product_or_sdk_imports(self):
        tree = ast.parse(ROOT_PREPARE + '\n' + ROOT_MUTATE)
        modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                modules.add(node.module.split('.')[0])
        self.assertLessEqual(modules, {'datetime', 'fcntl', 'hashlib', 'json', 'os', 'pathlib', 'platform', 'pwd', 're',
                                       'shutil', 'stat', 'subprocess', 'sys', 'tarfile', 'tempfile', 'time'})
        ast.parse(ROOT_PREPARE, feature_version=(3, 11))
        ast.parse(ROOT_MUTATE, feature_version=(3, 11))
        self.assertNotIn('import lurker_lab', ROOT_PREPARE)
        self.assertNotIn('import lurker_lab', ROOT_MUTATE)

    def test_embedded_header_verifier_retains_its_frozen_constants_and_required_functions(self):
        namespace = {}
        exec(AUDITOR_SOURCE, namespace)
        files = fixtures.files()
        observed = namespace['header_inventory'](fixtures.header(files), files, '0.1.0', 'x86_64')
        self.assertEqual(observed['files'], files)
        self.assertEqual(namespace['RPM_DB'], '/usr/lib/sysimage/rpm')
        with self.assertRaises(ValueError):
            namespace['header_inventory'](fixtures.header(files).replace('"x86_64"', '"other-cpu"'), files, '0.1.0', 'x86_64')
