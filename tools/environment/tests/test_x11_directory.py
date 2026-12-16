"""Check standard X11 directory setup selection, ownership and idempotence."""

import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment import x11_directory


class X11DirectoryControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.identity = SimpleNamespace(host_id='dragonflybsd', sudo='/usr/local/bin/sudo')
        self.enterContext(patch('platform.system', return_value='DragonFly'))

    def test_missing_directory_is_reported_without_mutation_during_inspection(self):
        with patch.object(x11_directory, 'DIRECTORY', self.root/'missing'), patch.object(x11_directory, 'command') as command:
            changes, value = x11_directory.prepare(self.identity, self.root, apply=False)
        self.assertEqual(changes, []); self.assertFalse(value['directory']); command.assert_not_called()

    def test_apply_uses_only_the_standard_directory_and_native_install_and_is_idempotent(self):
        absent = {'directory': False, 'uid': None, 'gid': None, 'mode': None}
        with patch.object(x11_directory, 'snapshot', side_effect=[absent, x11_directory.EXPECTED, x11_directory.EXPECTED]), \
             patch.object(x11_directory, 'command') as command:
            changes, value = x11_directory.prepare(self.identity, self.root, apply=True)
        self.assertEqual(len(changes), 1); self.assertEqual(value, x11_directory.EXPECTED)
        self.assertEqual(command.call_args.args[0][:4], [self.identity.sudo, '-n', '/bin/sh', '-c'])
        self.assertIn('/usr/bin/install -d -o root -g wheel -m 1777 /tmp/.X11-unix', command.call_args.args[0][4])
        self.assertNotIn('rm ', command.call_args.args[0][4])
        with patch.object(x11_directory, 'snapshot', return_value=x11_directory.EXPECTED), patch.object(x11_directory, 'command') as command:
            self.assertEqual(x11_directory.prepare(self.identity, self.root, apply=True), ([], x11_directory.EXPECTED))
        command.assert_not_called()

    def test_symlink_or_login_user_owner_cannot_be_reported_as_ready(self):
        directory = self.root/'directory'; directory.mkdir(mode=0o1777)
        link = self.root/'link'; link.symlink_to(directory)
        for path in (directory, link):
            with patch.object(x11_directory, 'DIRECTORY', path):
                value = x11_directory.snapshot()
            self.assertNotEqual(value, x11_directory.EXPECTED)
        self.assertFalse(value['directory'])

    def test_netbsd_uses_its_own_journal_and_native_sudo(self):
        identity = SimpleNamespace(host_id='netbsd', sudo='/usr/pkg/bin/sudo')
        absent = {'directory': False, 'uid': None, 'gid': None, 'mode': None}
        with patch('platform.system', return_value='NetBSD'), \
             patch.object(x11_directory, 'snapshot', side_effect=[absent, x11_directory.EXPECTED, x11_directory.EXPECTED]), \
             patch.object(x11_directory, 'command') as command:
            changes, value = x11_directory.prepare(identity, self.root, apply=True)
        self.assertEqual(value, x11_directory.EXPECTED)
        self.assertEqual(changes[0]['id'], 'netbsd-x11-directory')
        self.assertTrue((self.root/'netbsd-x11-directory.json').is_file())
        self.assertEqual(command.call_args.args[0][0], identity.sudo)

    def test_wrong_host_or_failed_postcondition_does_not_report_a_successful_change(self):
        with self.assertRaises(ValueError):
            x11_directory.prepare(SimpleNamespace(host_id='freebsd'), self.root, apply=True)
        with patch.object(x11_directory, 'snapshot', return_value={'directory': False}), patch.object(x11_directory, 'command'):
            with self.assertRaises(RuntimeError): x11_directory.prepare(self.identity, self.root, apply=True)
        self.assertIn('"status": "started"', (self.root/'dragonfly-x11-directory.json').read_text())
