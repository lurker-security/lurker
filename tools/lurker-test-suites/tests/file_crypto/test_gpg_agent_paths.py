from lurker_lab.common.scratch import scratch_root
from pathlib import Path
import socket
import tempfile
import unittest

from lurker_lab.suites.file_crypto.gpg_agent_paths import (admit_socket, native_socket_subdirectory,
                                             remove_empty_socket_directory, verify_directories)


class GnuPGAgentPathTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='ll-gap-', dir=scratch_root())
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.home = self.root / 'keyring'
        self.home.mkdir(mode=0o700)

    def test_native_home_fallback_is_admitted_and_does_not_remove_the_keyring(self):
        record = admit_socket(self.home, self.home / 'S.gpg-agent')
        self.assertTrue(verify_directories(record))
        self.assertTrue(remove_empty_socket_directory(record))
        self.assertTrue(self.home.is_dir())

    def test_only_the_hash_scoped_socket_directory_can_be_removed(self):
        runtime = self.root / 'runtime'
        runtime.mkdir(mode=0o700)
        scoped = runtime / native_socket_subdirectory(self.home)
        scoped.mkdir(mode=0o700)
        record = admit_socket(self.home, scoped / 'S.gpg-agent')
        self.assertTrue(remove_empty_socket_directory(record))
        self.assertTrue(runtime.is_dir())
        self.assertTrue(self.home.is_dir())

    def test_operator_runtime_directory_and_wrong_home_hash_are_refused(self):
        for name in ('gnupg', 'd.' + 'a' * 24):
            directory = self.root / name
            directory.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, 'outside this fixture'):
                admit_socket(self.home, directory / 'S.gpg-agent')

    def test_preexisting_socket_is_preserved_without_starting_or_closing_a_service(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            path = self.home / 'S.gpg-agent'
            server.bind(str(path))
            with self.assertRaisesRegex(ValueError, 'already contains state'):
                admit_socket(self.home, path)
            self.assertTrue(path.exists())

    def test_changed_directory_identity_or_contents_cannot_be_removed(self):
        scoped = self.root / native_socket_subdirectory(self.home)
        scoped.mkdir(mode=0o700)
        record = admit_socket(self.home, scoped / 'S.gpg-agent')
        (scoped / 'unrelated').write_bytes(b'preserve')
        self.assertFalse(remove_empty_socket_directory(record))
        record['directory_id']['inode'] = 0
        self.assertFalse(remove_empty_socket_directory(record))
        self.assertTrue((scoped / 'unrelated').is_file())

    def test_symlinked_or_nonprivate_directories_are_not_admitted(self):
        self.home.chmod(0o755)
        with self.assertRaises(ValueError):
            admit_socket(self.home, self.home / 'S.gpg-agent')
