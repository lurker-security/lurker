import ast
import inspect
import os
import resource
import unittest

import lurker_lab.suites.macos.macos_copy as copying
from lurker_lab.suites.macos.macos_tree import observe_app_files
from macos import test_macos_tree as fixtures


class ProtectedMacCopyControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ProtectedMacAppInventoryControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.destination = self.fixture.root / 'protected-copy'
        self.owner = os.getuid()

    def copy(self):
        copying.copy_app_files(self.fixture.app, self.destination, self.fixture.expected, self.owner)

    @unittest.skipIf(os.getuid() == 0, 'copy source must be owned by a nonroot login account')
    def test_copy_has_exact_bytes_and_links_without_replacing_existing_paths(self):
        link = self.fixture.app / 'Contents/MacOS/alias'
        link.symlink_to('lurker')
        self.fixture.expected['Contents/MacOS/alias'] = {'symlink': 'lurker'}
        empty = 'Contents/MacOS/empty-directory'
        (self.fixture.app / empty).mkdir(mode=0o755)
        self.fixture.expected[empty] = {'directory': True}
        self.copy()
        self.assertTrue(observe_app_files(self.destination, self.fixture.expected)['bytes_match'])
        self.assertEqual(os.readlink(self.destination / 'Contents/MacOS/alias'), 'lurker')
        self.assertTrue((self.destination / empty).is_dir())
        with self.assertRaises(FileExistsError):
            self.copy()

    @unittest.skipIf(os.getuid() == 0, 'copy source must be owned by a nonroot login account')
    def test_copy_handles_more_directories_than_available_descriptors(self):
        self.fixture.add_empty_directories(140)
        limits = resource.getrlimit(resource.RLIMIT_NOFILE)
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (32, limits[1]))
            self.copy()
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, limits)
        self.assertTrue(observe_app_files(self.destination, self.fixture.expected)['bytes_match'])

    @unittest.skipIf(os.getuid() == 0, 'copy source must be owned by a nonroot login account')
    def test_changed_bytes_leave_the_original_partial_copy_for_reconciliation(self):
        self.fixture.expected['Contents/MacOS/lurker']['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'inventoried bytes'):
            self.copy()
        self.assertTrue(self.destination.is_dir())
        with self.assertRaises(FileExistsError):
            self.copy()

    @unittest.skipIf(os.getuid() == 0, 'copy source must be owned by a nonroot login account')
    def test_source_directory_links_and_extra_entries_are_rejected(self):
        actual = self.fixture.app / 'Contents/MacOS'
        saved = self.fixture.root / 'saved'
        actual.rename(saved)
        actual.symlink_to(saved)
        with self.assertRaises(OSError):
            self.copy()
        self.assertTrue(self.destination.exists())
        actual.unlink()
        saved.rename(actual)
        self.destination = self.fixture.root / 'separate-copy-control'
        (actual / 'unexpected-empty').mkdir()
        with self.assertRaisesRegex(ValueError, 'unexpected or missing'):
            self.copy()

    def test_copy_program_remains_python39_data_only_code(self):
        source = inspect.getsource(copying.copy_app_files)
        tree = ast.parse(source, feature_version=(3, 9))
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom))
        self.assertEqual(imports, {'hashlib', 'os', 'pathlib', 'stat'})
        self.assertFalse(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {'eval', 'exec', 'compile'} for node in ast.walk(tree)))
