import os
import pwd
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.commands import BUILD_ENVIRONMENT
from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics
from lurker_lab.suites.linux import linux_userspace_veracrypt as vault


class LoginUserRefusals(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.case = Mock(work=work, retained=[], recipe=vault.linux_userspace_veracrypt_recipe('archlinux', 'V05'))
        with (patch.object(vault, 'installed_candidate', return_value='/installed/lurker'),
              patch.object(Path, 'exists', return_value=False)):
            self.session = vault.UserspaceVault(self.case, SimpleNamespace(environment={}),
                                                SimpleNamespace(uid=os.getuid()), {})

    def test_private_runtime_and_explicit_mode_for_all_operations(self):
        self.assertLessEqual(set(self.session.environment), BUILD_ENVIRONMENT)
        self.assertEqual(self.session.environment['TMPDIR'], str(self.case.work / 'tmp'))
        self.assertEqual(self.session.runtime, Path(pwd.getpwuid(os.getuid()).pw_dir).resolve() / '.lurker/run/userspace')
        for action in ('create', 'mount', 'close'):
            self.assertEqual(self.session.argv(action, ['entry']),
                             ['/installed/lurker', action, '--method', 'veracrypt', '--mode', 'unprivileged', 'entry'])

    def test_duplicate_refusals_use_no_secret_and_check_each_diagnostic(self):
        session = self.session
        session.source.touch(mode=0o600)
        session.original = vault.storage_source_record(session.source.stat())
        session.observe = Mock(return_value='original')
        session.payload = Mock(return_value='digest')
        expected = self.case.recipe['parameters']['private_diagnostics']
        messages = {'duplicate-original': b'Session is already mounted.',
                    'duplicate-hardlink': b'Container has an active userspace session. Unmount it first.'}

        def refused(label, argv, *args, **kwargs):
            self.assertTrue(session.source.samefile(argv[-2]))
            self.assertEqual(argv[1:6], ['mount', '--method', 'veracrypt', '--mode', 'unprivileged'])
            comparison = terminal_diagnostics(messages[label], expected[label])
            return {'exit': 1, 'status': 'completed', 'protocol_valid': True, 'diagnostics': comparison,
                    'duration_ms': 2, 'published_log': 'private', 'argv': argv}

        self.case.private_operation.side_effect = refused
        with patch.object(vault, 'mount_at', return_value=None), patch.object(vault, 'IMAGE_BYTES', 0):
            session.duplicate('original', 'digest')
        self.case.private_terminal_operation.assert_not_called()
        self.assertEqual([call.args[0] for call in self.case.private_operation.call_args_list], list(messages))
        for label in messages:
            self.case.check.assert_any_call(label + '-refused', True)
            self.assertFalse(terminal_diagnostics(b'unrelated error', expected[label])['active-session'])
        self.case.check.assert_any_call('duplicate-leaves-retired', True)
        self.assertEqual(session.source.stat().st_nlink, 1)
