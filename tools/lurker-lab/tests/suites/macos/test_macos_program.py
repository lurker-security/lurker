from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos.macos_program import administrator_python


class NativeMacAdministratorToolControls(unittest.TestCase):
    def test_only_the_protected_apple_command_line_tools_interpreter_is_selected(self):
        expected = '/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9'
        with patch.object(Path, 'exists', return_value=True), \
             patch('lurker_lab.suites.macos.macos_program.administrator_file', return_value=(expected, 'a' * 64)):
            self.assertEqual(administrator_python(), expected)

    def test_user_sdk_or_writable_application_ancestor_cannot_supply_root_python(self):
        for unsafe in ('/Users/lab/.local/python/bin/python3', '/opt/homebrew/bin/python3',
                       '/Applications/Xcode.app/Contents/Developer/usr/bin/python3'):
            with patch.object(Path, 'exists', return_value=True), \
                 patch('lurker_lab.suites.macos.macos_program.administrator_file', return_value=(unsafe, 'a' * 64)):
                with self.assertRaises(ValueError):
                    administrator_python()
        with patch.object(Path, 'exists', return_value=True), \
             patch('lurker_lab.suites.macos.macos_program.administrator_file', side_effect=ValueError('writable ancestor')):
            with self.assertRaisesRegex(ValueError, 'writable ancestor'):
                administrator_python()
        with patch.object(Path, 'exists', return_value=False):
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                administrator_python()
