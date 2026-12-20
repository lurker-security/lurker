from lurker_lab.common.scratch import scratch_root
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest

from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees


class PrivateTreeCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='ll-cleanup-', dir=scratch_root())
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.case = SimpleNamespace(work=self.root, retained=[])
        for name in ('payload', 'home', 'tmp'):
            (self.root / name).mkdir(mode=0o700)
        self.private = self.root / 'payload/Private-filename-fixture-4372619'
        self.private.write_bytes(b'private fixture bytes')

    def test_nested_private_keyring_data_is_removed_without_recording_entry_names(self):
        keyring = self.root / 'home/.gnupg/private-keys-v1.d'
        keyring.mkdir(parents=True, mode=0o700)
        (keyring / 'private fixture filename').write_bytes(b'private key control')
        result = cleanup_private_trees(self.case)
        self.assertTrue(result['clean'])
        self.assertEqual(result['removed_trees'], 3)
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertNotIn('4372619', str(result))
        self.assertNotIn('private fixture filename', str(result))

    def test_a_live_socket_preserves_all_private_trees_and_credentials(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(self.root / 'home/S.agent'))
            server.listen(1)
            result = cleanup_private_trees(self.case)
            self.assertFalse(result['clean'])
            self.assertEqual(result['trees']['home']['sockets'], 1)
            self.assertTrue(self.private.is_file())
            self.assertTrue((self.root / 'home/S.agent').exists())

    def test_a_retained_process_prevents_even_the_cleanup_observation(self):
        self.case.retained.append({'kind': 'process', 'pid': 1, 'signature': 'inert control'})
        result = cleanup_private_trees(self.case)
        self.assertEqual(result, {'clean': False, 'problem': 'retained-process-ownership', 'trees': {}})
        self.assertTrue(self.private.is_file())

    def test_a_symlinked_root_is_not_followed_or_removed(self):
        (self.root / 'tmp').rmdir()
        (self.root / 'tmp').symlink_to(self.root / 'payload')
        result = cleanup_private_trees(self.case)
        self.assertFalse(result['clean'])
        self.assertTrue(self.private.is_file())
        self.assertTrue((self.root / 'tmp').is_symlink())

    def test_inner_symlinks_do_not_extend_cleanup_to_other_files(self):
        foreign = self.root / 'foreign'
        foreign.mkdir()
        saved = foreign / 'saved'
        saved.write_bytes(b'preserve unrelated fixture')
        (self.root / 'home/linked').symlink_to(foreign, target_is_directory=True)
        result = cleanup_private_trees(self.case)
        self.assertTrue(result['clean'])
        self.assertEqual(saved.read_bytes(), b'preserve unrelated fixture')

    def test_unsafe_root_permissions_and_unplanned_names_are_refused(self):
        (self.root / 'home').chmod(0o755)
        self.assertFalse(cleanup_private_trees(self.case)['clean'])
        self.assertTrue(self.private.is_file())
        for names in ((), ('payload', 'payload'), ('../foreign',), ('source',)):
            with self.subTest(names=names), self.assertRaises(ValueError):
                cleanup_private_trees(self.case, names)

    def test_unbounded_directory_depth_preserves_the_entire_fixture(self):
        nested = self.root / 'home'
        for _ in range(35):
            nested = nested / 'nested'
            nested.mkdir(mode=0o700)
        result = cleanup_private_trees(self.case)
        self.assertFalse(result['clean'])
        self.assertGreater(result['trees']['home']['errors'], 0)
        self.assertTrue(self.private.is_file())
