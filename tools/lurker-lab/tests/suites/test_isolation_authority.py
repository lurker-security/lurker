import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_authority import administrator_python, native_guards


class IsolationAuthorityControls(unittest.TestCase):
    def test_each_native_family_selects_its_existing_guard_contract(self):
        expected = {'Linux': 'linux_guard', 'FreeBSD': 'pkg_guard', 'DragonFly': 'pkg_guard',
                    'NetBSD': 'netbsd_guard', 'OpenBSD': 'openbsd_guard'}
        for system, name in expected.items():
            self.assertTrue(native_guards(system).__name__.endswith('.' + name))
        from lurker_lab.common import openbsd_guard
        self.assertIs(native_guards('OpenBSD'), openbsd_guard)
        with self.assertRaisesRegex(ValueError, 'no administrator adapter'):
            native_guards('Darwin')

    def test_bsd_administrator_python_uses_protected_native_package_selection(self):
        with patch('lurker_lab.suites.packages.pkg_program.administrator_python', return_value='/usr/local/bin/python3.15') as select:
            for system in ('FreeBSD', 'DragonFly'):
                self.assertEqual(administrator_python(system), '/usr/local/bin/python3.15')
            self.assertEqual(select.call_count, 2)

    def test_other_families_use_their_own_guarded_python_selection(self):
        for system in ('Linux', 'NetBSD', 'OpenBSD'):
            module = native_guards(system)
            with patch.object(module, 'administrator_python', return_value='protected-native-python') as select:
                self.assertEqual(administrator_python(system), 'protected-native-python')
                select.assert_called_once_with()
