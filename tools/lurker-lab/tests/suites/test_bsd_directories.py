from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.bsd.bsd_directories import retire_private_directories


class BsdPrivateDirectoryControls(unittest.TestCase):
    def test_all_scope_records_are_validated_before_removing_any_directory(self):
        identity = {'device': 1, 'inode': 2, 'mode': 0o755}
        for prefix in ('usr/pkg', 'usr/local'):
            for name in (prefix+'/bin', prefix+'/share/other', prefix+'/share/lurker/../other', '/'+prefix+'/share/lurker'):
                with self.subTest(prefix=prefix, name=name), patch.object(Path, 'rmdir') as remove, self.assertRaises(ValueError):
                    retire_private_directories({prefix+'/share/lurker': identity, name: identity}, prefix, lambda *args: None)
                remove.assert_not_called()

    def test_changed_inode_or_nonempty_directory_cannot_be_removed(self):
        identity = {'device': 1, 'inode': 2, 'mode': 0o755}
        with patch('os.path.lexists', return_value=True), patch.object(Path, 'rmdir') as remove:
            with self.assertRaisesRegex(ValueError, 'identity changed'):
                retire_private_directories({'usr/local/share/lurker': identity}, 'usr/local',
                                           lambda *args: SimpleNamespace(stat=lambda: SimpleNamespace(st_dev=1, st_ino=3, st_mode=0o40755)))
            remove.assert_not_called()
            remove.side_effect = OSError('directory not empty')
            with self.assertRaisesRegex(OSError, 'not empty'):
                retire_private_directories({'usr/local/share/lurker': identity}, 'usr/local',
                                           lambda *args: SimpleNamespace(stat=lambda: SimpleNamespace(st_dev=1, st_ino=2, st_mode=0o40755)))

    def test_absent_owned_directory_needs_no_filesystem_mutation(self):
        with patch('os.path.lexists', return_value=False), patch.object(Path, 'rmdir') as remove:
            value = retire_private_directories({'usr/local/share/lurker': {'device': 1, 'inode': 2, 'mode': 0o755}}, 'usr/local', None)
            self.assertEqual(value['absent'], ['usr/local/share/lurker'])
            self.assertEqual(value['removed'], [])
            remove.assert_not_called()
