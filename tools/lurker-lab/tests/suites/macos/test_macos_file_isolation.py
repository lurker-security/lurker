"""Check Mac E11 path coverage without running the Mac launcher."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.file_discovery import discovery_candidates
from lurker_lab.suites.macos.macos_file_isolation import check_discovery, discovery_scope, sandbox_prefix


class MacFileIsolationControls(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.control = self.work / 'deny-control'
        self.control.touch()
        self.bin = self.work / 'bin'
        self.bin.mkdir()
        for name in ('gpg', 'openssl'):
            tool = self.work / name
            tool.write_bytes(b'Inert tool')
            tool.chmod(0o700)
            (self.bin / name).symlink_to(tool)

    def test_profile_covers_every_product_fallback_path_and_resolved_alias(self):
        for missing, retained in [('gnupg', 'openssl'), ('openssl', 'gpg')]:
            with self.subTest(missing=missing):
                scope = discovery_scope(missing, self.bin / retained, self.control)
                with patch('lurker_lab.suites.macos.macos_file_isolation.trusted_path', return_value=self.work / retained):
                    prefix = sandbox_prefix('/private/python', scope)
                self.assertEqual(prefix[1], '-p')
                expected = discovery_candidates(missing, str(self.bin))
                self.assertEqual(scope['candidates'], expected)
                for path in [*expected, str(self.control), str(self.work / ('gpg' if missing == 'gnupg' else 'openssl'))]:
                    self.assertIn('(literal "' + path + '")', prefix[2])
                self.assertNotIn('(literal "' + str(self.work / retained) + '")', prefix[2])
                compile(prefix[-2], 'sandbox-discovery', 'exec')

    def test_accessible_fallback_missing_control_and_changed_retained_tool_are_rejected(self):
        scope = discovery_scope('openssl', self.bin / 'gpg', self.control)
        fallback = '/usr/local/bin/eopenssl'
        for fault in (None, 'visible', 'executable', 'control', 'retained', 'replaced'):
            with self.subTest(fault=fault):
                def observe(path):
                    if fault == 'visible' and path == fallback:
                        return object()
                    if path in scope['existing'] and not (fault == 'control' and path == str(self.control)):
                        raise PermissionError
                    raise FileNotFoundError

                def access(path, mode):
                    return str(path) in {scope['retained'], scope['target']} or (fault == 'executable' and path == fallback)

                with (patch.dict(os.environ, PATH=scope['search_path']), patch('os.stat', side_effect=observe),
                      patch('os.access', side_effect=access)):
                    if not fault:
                        check_discovery(scope)
                        continue
                    record = dict(scope['retained_record'])
                    if fault == 'retained':
                        record['sha256'] = '0' * 64
                    if fault == 'replaced':
                        record['inode'] += 1
                    with self.assertRaises(ValueError) as error:
                        check_discovery(scope | {'retained_record': record})
                    if fault in ('visible', 'executable'):
                        self.assertIn(fallback, str(error.exception))

    def test_embedded_program_rechecks_identity_before_exec(self):
        scope = discovery_scope('openssl', self.bin / 'gpg', self.control)
        with patch('lurker_lab.suites.macos.macos_file_isolation.trusted_path', return_value=self.work / 'gpg'):
            program, packet = sandbox_prefix('/private/python', scope)[-2:]
        command = [scope['retained'], '--version']
        with (patch.dict(os.environ, PATH=scope['search_path']), patch('sys.argv', ['-c', packet, *command]),
              patch('os.stat', side_effect=PermissionError), patch('os.execv') as launch,
              patch('os.access', side_effect=lambda path, mode: str(path) in {scope['retained'], scope['target']})):
            exec(program, {})
            launch.assert_called_once_with(command[0], command)
            launch.reset_mock()
            os.environ['PATH'] = '/usr/bin'
            with self.assertRaisesRegex(ValueError, 'PATH'):
                exec(program, {})
            launch.assert_not_called()

    def test_unsafe_profile_literal_and_unrecognized_retained_tool_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'safe sandbox literal'):
            discovery_scope('openssl', self.bin / 'gpg', self.work / 'untrusted"literal')
        with self.assertRaisesRegex(ValueError, 'outside'):
            discovery_scope('openssl', self.bin / 'openssl', self.control)
