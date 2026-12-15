from pathlib import Path
import platform
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd.netbsd_native import configuration_text, retire_directories


class NetbsdNativeBoundaryControls(unittest.TestCase):
    def test_private_configuration_cannot_encode_database_path_with_a_new_setting(self):
        with patch('lurker_lab.suites.netbsd.netbsd_native.root_path', side_effect=lambda value, directory=False: Path(value)):
            for value in ('/protected/database\nPKG_PATH=unbound', '/protected/ambiguous database'):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    configuration_text({'database': value, 'refcount_database': '/protected/refcount'})

    def test_registered_candidate_refuses_directory_retirement_before_any_filesystem_change(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch('lurker_lab.suites.netbsd.netbsd_native.root_path', side_effect=lambda value, directory=False: Path(value)), \
                patch.object(Path, 'rmdir') as remove:
            with self.assertRaisesRegex(ValueError, 'registration must be absent'):
                retire_directories({}, directory, lambda argv: {'exit': 0, 'stdout': 'lurker-0.1.0\n', 'stderr': ''})
            remove.assert_not_called()

    def test_unrelated_directories_or_changed_inodes_cannot_be_retired(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory)
            identity = {'device': 1, 'inode': 2, 'mode': 0o755}
            def checked(value, directory=False):
                return database if str(value) == str(database) else SimpleNamespace(stat=lambda: SimpleNamespace(st_dev=1, st_ino=3, st_mode=0o40755))
            with patch('lurker_lab.suites.netbsd.netbsd_native.root_path', side_effect=checked), patch('os.path.lexists', return_value=True), \
                    patch.object(Path, 'rmdir') as remove:
                for value in ('usr/pkg/share/other', 'usr/pkg/bin', 'usr/pkg/share/lurker/../other', '/usr/pkg/share/lurker',
                              'usr/pkg/share/lurker'):
                    with self.subTest(value=value), self.assertRaises(ValueError):
                        retire_directories({value: identity}, database, lambda argv: {'exit': 1, 'stdout': '', 'stderr': ''})
                remove.assert_not_called()


@unittest.skipUnless(platform.system() == 'NetBSD', 'native NetBSD package database paths are required')
class NativeNetbsdConfigurationControls(unittest.TestCase):
    def test_private_configuration_uses_the_protected_native_databases_and_no_repository(self):
        value = configuration_text({'database': '/usr/pkg/pkgdb', 'refcount_database': '/usr/pkg/pkgdb.refcount'})
        fields = dict(line.split('=', 1) for line in value.splitlines())
        self.assertEqual(fields['PKG_DBDIR'], '/usr/pkg/pkgdb')
        self.assertEqual(fields['PKG_REFCOUNT_DBDIR'], '/usr/pkg/pkgdb.refcount')
        self.assertEqual(fields['PKG_PATH'], '')
        self.assertEqual(fields['CHECK_OS_VERSION'], 'yes')
        self.assertEqual(fields['CHECK_LICENSE'], 'always')
