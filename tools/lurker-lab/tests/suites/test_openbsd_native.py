from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.openbsd_native import package_command


class OpenbsdNativeCommandControls(unittest.TestCase):
    def test_rejects_unbound_transactions_actions_and_versions_before_path_access(self):
        for transaction, action, version in (('../escape', 'install', '0.1.0'), ('a'*32, 'upgrade', '0.1.0'),
                                             ('a'*32, 'remove', '*'), ('a'*32, 'install', '0.1.0;id')):
            with self.subTest(action=action, version=version), \
                    patch('lurker_lab.suites.openbsd_native.root_path') as protected, self.assertRaises(ValueError):
                package_command(transaction, action, version)
            protected.assert_not_called()

    def test_commands_cannot_download_from_default_mirrors_or_remove_dependencies(self):
        transaction = 'a'*32
        def protected(value, directory=False, single=False):
            return Path(value)
        with patch('lurker_lab.suites.openbsd_native.root_path', side_effect=protected), \
                patch.object(Path, 'stat', return_value=SimpleNamespace(st_mode=0o40700)):
            install = package_command(transaction, 'install', '0.1.0')
            remove = package_command(transaction, 'remove', '0.1.0')
        self.assertEqual(install[0:2], ['/usr/bin/env', '-i'])
        self.assertIn('TRUSTED_PKG_PATH=', install)
        self.assertIn('PKG_PATH=/usr/local/share/lurker-lab/openbsd-candidates/'+transaction, install)
        self.assertEqual(install[-6:], ['/usr/sbin/pkg_add', '-a', '-I', '-D', 'unsigned',
                                        '/usr/local/share/lurker-lab/openbsd-candidates/'+transaction+'/lurker-0.1.0.tgz'])
        self.assertEqual(remove[-3:], ['/usr/sbin/pkg_delete', '-I', 'lurker-0.1.0'])
        self.assertNotIn('-a', remove)
        self.assertNotIn('-D', remove)

    def test_refuses_a_shared_native_temporary_directory(self):
        with patch('lurker_lab.suites.openbsd_native.root_path', side_effect=lambda value, *args, **kwargs: Path(value)), \
                patch.object(Path, 'stat', return_value=SimpleNamespace(st_mode=0o40755)), \
                self.assertRaisesRegex(ValueError, 'not private'):
            package_command('a'*32, 'install', '0.1.0')
