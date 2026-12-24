import ast
from pathlib import Path
import unittest

from lurker_lab.suites.packages.arch_prepare import ROOT_PREPARE
from lurker_lab.suites.packages.arch_mutation import ROOT_MUTATE
from lurker_lab.suites.packages.arch_program import AUDITOR_SOURCE
from packages import test_arch_metadata as fixtures


class FixedArchProgramControls(unittest.TestCase):
    def test_standalone_root_program_has_only_standard_library_imports(self):
        tree = ast.parse(ROOT_PREPARE + '\n' + ROOT_MUTATE, feature_version=(3, 11))
        modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                modules.add(node.module.split('.')[0])
        self.assertLessEqual(modules, {'datetime', 'fcntl', 'gzip', 'hashlib', 'io', 'json', 'os', 'pathlib', 'platform', 'pwd', 're',
                                       'shutil', 'stat', 'subprocess', 'sys', 'tarfile', 'tempfile', 'time'})
        self.assertNotIn('import lurker_lab', ROOT_PREPARE)
        self.assertNotIn('import lurker_lab', ROOT_MUTATE)

    def test_embedded_metadata_checks_and_private_configuration_have_fixed_bindings(self):
        namespace = {}
        exec(AUDITOR_SOURCE, namespace)
        package, build = fixtures.metadata()
        value = namespace['inspect_metadata'](package, build, '0.1.0', 'x86_64', '2.39', 123)
        self.assertEqual(value['name'], 'lurker')
        root = Path('/srv/build/lurker/protected/lab/arch-transactions')/('a'*32)
        text = namespace['configuration_text'](root, 'x86_64')
        self.assertIn('DBPath = /var/lib/pacman/\n', text)
        self.assertIn('LocalFileSigLevel = Never\n', text)
        self.assertIn('RemoteFileSigLevel = Required\n', text)
        self.assertNotIn('Include', text)
        self.assertEqual(namespace['PACMAN'], '/usr/bin/pacman')
