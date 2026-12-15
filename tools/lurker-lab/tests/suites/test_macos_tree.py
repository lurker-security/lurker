import ast
import hashlib
import inspect
import os
from pathlib import Path
import resource
import tempfile
import unittest

from lurker_lab.suites.macos.macos_tree import observe_app_files, validate_app_files


class ProtectedMacAppInventoryControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.app = self.root / 'Lurker.app'
        self.app.mkdir(mode=0o755)
        self.expected = {}
        for name in ('lurker', 'lurker-helper', 'lurker-desktop'):
            relative = 'Contents/MacOS/' + name
            path = self.app / relative
            for directory in reversed(path.parents):
                if directory != self.app and self.app in directory.parents:
                    directory.mkdir(mode=0o755, exist_ok=True)
            path.write_bytes(b'inert native byte fixture')
            path.chmod(0o755)
            self.expected[relative] = {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'bytes': path.stat().st_size, 'mode': 0o755}

    def add_empty_directories(self, count):
        for index in range(count):
            relative = f'Contents/empty-{index}'
            (self.app / relative).mkdir(mode=0o755)
            self.expected[relative] = {'directory': True}

    def test_exact_bytes_do_not_imply_administrator_ownership(self):
        result = observe_app_files(self.app, self.expected)
        self.assertTrue(result['bytes_match'])
        self.assertEqual(result['admin_owned'], os.getuid() == 0 and os.getgid() == 0)
        (self.app / 'Contents/MacOS/lurker').write_bytes(b'changed bytes')
        self.assertEqual(observe_app_files(self.app, self.expected)['changed'], ['Contents/MacOS/lurker'])

    def test_observes_more_directories_than_available_descriptors(self):
        self.add_empty_directories(140)
        limits = resource.getrlimit(resource.RLIMIT_NOFILE)
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (32, limits[1]))
            result = observe_app_files(self.app, self.expected)
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, limits)
        self.assertTrue(result['bytes_match'])
        self.assertEqual(result['expected_files'], 143)

    def test_directory_links_extra_directories_and_hardlinks_are_not_accepted(self):
        actual = self.app / 'Contents/MacOS'
        saved = self.app / 'Contents/saved'
        actual.rename(saved)
        actual.symlink_to('saved')
        result = observe_app_files(self.app, self.expected)
        self.assertFalse(result['bytes_match'])
        self.assertIn('Contents/MacOS', result['unsafe'])
        actual.unlink()
        saved.rename(actual)
        (actual / 'unexpected-empty').mkdir()
        self.assertIn('Contents/MacOS/unexpected-empty', observe_app_files(self.app, self.expected)['unexpected'])
        os.link(actual / 'lurker', self.root / 'alias')
        self.assertIn('Contents/MacOS/lurker', observe_app_files(self.app, self.expected)['changed'])

    def test_internal_links_are_bound_and_escaping_targets_or_unsupported_modes_are_rejected(self):
        link = self.app / 'Contents/MacOS/alias'
        link.symlink_to('lurker')
        self.expected['Contents/MacOS/alias'] = {'symlink': 'lurker'}
        self.assertTrue(observe_app_files(self.app, self.expected)['bytes_match'])
        for target in ('/etc/passwd', '../../../outside', 'alias'):
            self.expected['Contents/MacOS/alias'] = {'symlink': target}
            with self.assertRaises(ValueError):
                validate_app_files(self.expected)
        del self.expected['Contents/MacOS/alias']
        self.expected['Contents/MacOS/lurker']['mode'] = 0o777
        with self.assertRaises(ValueError):
            validate_app_files(self.expected)

    def test_fixed_observer_uses_only_apple_python_39_standard_library_syntax(self):
        source = inspect.getsource(validate_app_files) + '\n' + inspect.getsource(observe_app_files)
        ast.parse(source, feature_version=(3, 9))
        imports = {alias.name for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module for node in ast.walk(ast.parse(source)) if isinstance(node, ast.ImportFrom))
        self.assertEqual(imports, {'re', 'pathlib', 'hashlib', 'os', 'stat'})
        self.assertNotIn('file_digest', source.replace('file_digest()', 'chunk hashes'))
