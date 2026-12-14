"""Check Mac E11 path coverage without running the Mac launcher."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_discovery import discovery_candidates
from lurker_lab.suites.macos_file_isolation import check_discovery, discovery_scope, sandbox_prefix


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
                with patch('lurker_lab.suites.macos_file_isolation.trusted_path', return_value=self.work / retained):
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
        for fault in (None, 'visible', 'executable', 'control', 'retained'):
            with self.subTest(fault=fault):
                def observe(path):
                    if fault == 'visible' and path == fallback:
                        return object()
                    if path in scope['existing'] and not (fault == 'control' and path == str(self.control)):
                        raise PermissionError
                    raise FileNotFoundError

                def access(path, mode):
                    return path == scope['retained'] or (fault == 'executable' and path == fallback)

                with (patch.dict(os.environ, PATH=scope['search_path']), patch('os.stat', side_effect=observe),
                      patch('os.access', side_effect=access)):
                    if fault:
                        with self.assertRaises(ValueError):
                            check_discovery(scope | ({'retained_sha256': '0' * 64} if fault == 'retained' else {}))
                    else:
                        check_discovery(scope)

    def test_unsafe_profile_literal_and_unrecognized_retained_tool_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'safe sandbox literal'):
            discovery_scope('openssl', self.bin / 'gpg', self.work / 'untrusted"literal')
        with self.assertRaisesRegex(ValueError, 'outside'):
            discovery_scope('openssl', self.bin / 'openssl', self.control)
