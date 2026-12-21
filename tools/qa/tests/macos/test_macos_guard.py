import ast
import inspect
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import os
import stat

from lurker_lab.suites.macos import macos_guard


class MacTransactionGuardControls(unittest.TestCase):
    def test_system_link_is_resolved_only_at_the_root(self):
        physical = Path('/opt/srv/build/job')
        link = os.stat_result((stat.S_IFLNK, 4, 1, 1, 0, 0, 7, 0, 0, 0))
        directory = os.stat_result((stat.S_IFDIR, 17, 1, 1, 502, 20, 0, 0, 0, 0))
        with patch.object(Path, 'lstat', side_effect=[link, directory, directory]), \
             patch.object(Path, 'resolve', side_effect=[Path('/opt/srv'), physical]):
            self.assertEqual(macos_guard.case_directory('/srv/build/job'), physical)
        user_link = os.stat_result((stat.S_IFLNK, 4, 1, 1, 502, 20, 7, 0, 0, 0))
        with patch.object(Path, 'lstat', return_value=user_link), self.assertRaises(ValueError):
            macos_guard.case_directory('/srv/build/job')

    def test_no_link_in_the_job_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.assertEqual(macos_guard.case_directory(root), root)
            (root/'alias').symlink_to(root)
            with self.assertRaises(ValueError):
                macos_guard.case_directory(root/'alias')

    def test_numeric_boot_identity_is_independent_of_local_display_timezone(self):
        first = '{ sec = 1796559743, usec = 853208 } Sun Dec  6 19:22:23 2026'
        second = '{ sec = 1796559743, usec = 853208 } Sun Dec  6 12:22:23 2026\n'
        self.assertEqual(macos_guard.boot_fields(first), (1796559743, 853208))
        self.assertEqual(macos_guard.boot_fields(first), macos_guard.boot_fields(second))
        self.assertNotEqual(macos_guard.boot_fields(first), macos_guard.boot_fields('{ sec = 1796559744, usec = 853208 }'))
        for invalid in ('', 'boot-id', '{ sec = 0, usec = 0 }', '{ sec = 1, usec = 1000000 }',
                        '{ sec = 1, usec = 0 }\nother record', True):
            with self.assertRaises(ValueError):
                macos_guard.boot_fields(invalid)

    def test_boot_session_uuid_is_canonical_and_distinct_from_a_legacy_timestamp(self):
        boot = 'C81E5907-BC84-42B8-A8E3-0042A1B6B619'
        self.assertEqual(macos_guard.boot_fields(boot.lower() + '\n'), boot)
        self.assertNotEqual(macos_guard.boot_fields(boot), macos_guard.boot_fields('{ sec = 1796559743, usec = 853208 }'))
        with self.assertRaises(ValueError):
            macos_guard.boot_fields('00000000-0000-0000-0000-000000000000')

    def test_private_sdk_and_directory_links_cannot_be_administrator_paths(self):
        native = Path('/bin/sh').resolve()
        self.assertEqual(macos_guard.trusted_path(native), native)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'user-python'
            path.write_bytes(b'inert untrusted executable')
            path.chmod(0o755)
            with self.assertRaises(ValueError):
                macos_guard.trusted_path(path)
            link = path.with_name('linked-native')
            link.symlink_to(native)
            with self.assertRaises(ValueError):
                macos_guard.trusted_path(link)

    def test_unscoped_commands_and_labels_fail_before_any_journal_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for label, argv, deadline in (('bad/../label', ['/bin/ps'], 30), ('probe', ['/untrusted/app'], 30),
                                          ('probe', ['/bin/ps'], 0), ('probe', ['/bin/ps'], True)):
                with self.assertRaises(ValueError):
                    macos_guard.native_query(root, label, argv, deadline)
                self.assertEqual(list(root.iterdir()), [])

    def test_fixed_guard_functions_use_python39_syntax_and_no_private_packages(self):
        functions = (macos_guard.boot_fields, macos_guard.trusted_path, macos_guard.trusted_directory,
                     macos_guard.save_record, macos_guard.guard_owner, macos_guard.native_query)
        source = '\n'.join(inspect.getsource(function) for function in functions)
        tree = ast.parse(source, feature_version=(3, 9))
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom))
        self.assertEqual(imports, {'re', 'pathlib', 'os', 'stat', 'json', 'tempfile', 'hashlib', 'subprocess', 'sys'})
