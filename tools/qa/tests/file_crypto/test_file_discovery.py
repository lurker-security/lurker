import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.file_crypto.file_discovery import OPENSSL_FALLBACKS, absolute_path, absent_candidates, discovery_candidates


class FileDiscoveryControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_gnupg_includes_both_names_in_path_and_every_static_fallback(self):
        paths = discovery_candidates('gnupg', '/private/tools:/usr/bin:relative::.')
        self.assertEqual(paths[:2], ['/private/tools/gpg', '/private/tools/gpg2'])
        self.assertEqual(len(paths), len(set(paths)))
        for directory in ('/opt/homebrew/bin', '/usr/pkg/bin', '/usr/local/bin', '/usr/bin'):
            for name in ('gpg', 'gpg2'):
                self.assertIn(directory + '/' + name, paths)
        self.assertFalse(any('relative' in value for value in paths))

    def test_openssl_includes_eopenssl_and_all_versioned_homebrew_fallbacks(self):
        paths = discovery_candidates('openssl', '/private/tools:/usr/bin')
        self.assertEqual(paths[0], '/private/tools/openssl')
        for name in ('eopenssl', 'eopenssl40', 'eopenssl35'):
            self.assertIn('/usr/local/bin/' + name, paths)
        self.assertTrue(set(OPENSSL_FALLBACKS).issubset(paths))
        self.assertEqual(len(paths), len(set(paths)))

    def test_empty_path_does_not_hide_hardcoded_candidates(self):
        for backend in ('gnupg', 'openssl'):
            observed = absent_candidates(self.root, backend, '')
            self.assertTrue(observed['absent'])
            self.assertGreater(len(observed['candidates']), 0)

    def test_missing_path_tool_does_not_hide_a_fallback_executable(self):
        target = self.root / 'usr/local/bin/eopenssl'
        target.parent.mkdir(parents=True)
        target.write_bytes(b'present fixture')
        observed = absent_candidates(self.root, 'openssl', '/empty')
        self.assertFalse(observed['absent'])
        self.assertEqual(observed['present'], ['/usr/local/bin/eopenssl'])

    def test_nonexecutable_file_and_dangling_link_cannot_prove_absent_entries(self):
        target = self.root / 'usr/bin/gpg'
        target.parent.mkdir(parents=True)
        target.write_bytes(b'nonexecutable')
        target.chmod(0o600)
        (target.parent / 'gpg2').symlink_to('missing-target')
        self.assertEqual(absent_candidates(self.root, 'gnupg', '')['present'], ['/usr/bin/gpg', '/usr/bin/gpg2'])

    def test_symlinked_candidate_parent_is_rejected_before_following_it(self):
        (self.root / 'usr').symlink_to('/usr')
        with self.assertRaisesRegex(ValueError, 'non-directory ancestor'):
            absent_candidates(self.root, 'openssl', '')

    def test_symlinked_root_is_rejected(self):
        link = self.root / 'root-link'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'canonical isolated root'):
            absent_candidates(link, 'gnupg', '')

    def test_ambiguous_absolute_path_and_input_bounds_are_rejected(self):
        for value in ('relative', '//usr/bin', '/usr/../bin', '/usr/./bin', '/a b', '/a\n', '/' + 'a'*4096):
            with self.assertRaises(ValueError):
                absolute_path(value)
        for backend, path in (('age', ''), ('openssl', ':'.join('/a' for _ in range(257))), ('gnupg', '/a/../b')):
            with self.assertRaises(ValueError):
                discovery_candidates(backend, path)

    def test_inspection_never_changes_host_path_or_private_target_bytes(self):
        target = self.root / 'usr/bin/openssl'
        target.parent.mkdir(parents=True)
        target.write_bytes(b'original fixture')
        before = target.stat()
        absent_candidates(self.root, 'openssl', '/usr/bin')
        after = target.stat()
        self.assertEqual((before.st_dev, before.st_ino, before.st_mtime_ns), (after.st_dev, after.st_ino, after.st_mtime_ns))
        self.assertEqual(target.read_bytes(), b'original fixture')
