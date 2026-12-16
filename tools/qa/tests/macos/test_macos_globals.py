import ast
import hashlib
import inspect
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos.macos_globals import global_installation


class ExistingMacInstallationControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.app = self.home / 'Applications/Lurker.app'
        self.binary = self.app / 'Contents/MacOS/lurker'
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b'original app bytes')

    def test_whole_existing_app_and_cli_links_are_recorded_without_following_them(self):
        link = self.app / 'Contents/framework-link'
        link.symlink_to('/etc/private-control-file-must-not-be-read')
        cli = self.home / '.local/bin/lurker'
        cli.parent.mkdir(parents=True)
        cli.symlink_to(self.binary)
        observed = global_installation(self.home)
        app = observed['paths'][str(self.app)]
        self.assertEqual(app['entries']['Contents']['entries']['framework-link']['kind'], 'symlink')
        self.assertEqual(app['entries']['Contents']['entries']['MacOS']['entries']['lurker']['sha256'], hashlib.sha256(b'original app bytes').hexdigest())
        self.assertEqual(observed['paths'][str(cli)]['target'], str(self.binary))
        self.assertEqual(observed, global_installation(self.home))

    def test_app_content_changes_are_visible_even_when_the_bundle_directory_is_unchanged(self):
        before = global_installation(self.home)
        old_inode = self.app.stat().st_ino
        self.binary.write_bytes(b'changed app bytes')
        after = global_installation(self.home)
        self.assertEqual(self.app.stat().st_ino, old_inode)
        self.assertNotEqual(before['paths'][str(self.app)], after['paths'][str(self.app)])

    def test_a_disappearing_nested_file_is_not_reported_as_an_absent_application(self):
        original = os.stat
        parent_inode = self.binary.parent.stat().st_ino
        def disappear(path, *args, **kwargs):
            descriptor = kwargs.get('dir_fd')
            if path == 'lurker' and descriptor is not None and os.fstat(descriptor).st_ino == parent_inode:
                raise FileNotFoundError('file disappeared during the snapshot')
            return original(path, *args, **kwargs)
        with patch('os.stat', side_effect=disappear), self.assertRaises(FileNotFoundError):
            global_installation(self.home)

    def test_existing_app_link_is_metadata_and_python39_source_has_no_private_imports(self):
        self.binary.unlink()
        self.binary.parent.rmdir()
        self.binary.parent.parent.rmdir()
        self.app.rmdir()
        self.app.symlink_to('/unavailable/actual-application')
        self.assertEqual(global_installation(self.home)['paths'][str(self.app)]['kind'], 'symlink')
        source = inspect.getsource(global_installation)
        tree = ast.parse(source, feature_version=(3, 9))
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom))
        self.assertEqual(imports, {'hashlib', 'os', 'pathlib', 'stat'})
