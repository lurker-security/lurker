import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.file_crypto.file_objects import LIMIT, descriptor_snapshot, object_snapshot, publication_observation


class FileObjectControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / 'output'
        self.path.write_bytes(b'original public fixture')
        self.path.chmod(0o600)

    def test_ctime_exception_is_specific_to_freebsd(self):
        from lurker_lab.suites.file_crypto.file_objects import same_protected_object
        original = object_snapshot(self.path)
        changed = original | dict(ctime_ns=original['ctime_ns'] + 1)
        self.assertTrue(same_protected_object(original, changed))
        self.assertTrue(same_protected_object(original, changed, 'freebsd'))
        self.assertFalse(same_protected_object(original, changed, 'debian'))
        for name in ('inode', 'device', 'mtime_ns', 'mode', 'uid', 'gid', 'links', 'bytes', 'sha256', 'valid'):
            with self.subTest(field=name):
                self.assertFalse(same_protected_object(original, changed | {name: None}, 'freebsd'))

    def hold(self):
        descriptor = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        self.addCleanup(os.close, descriptor)
        return descriptor

    def test_atomic_replace_preserves_original_open_inode(self):
        descriptor = self.hold()
        original = object_snapshot(self.path)
        staged = self.root / 'stage'
        staged.write_bytes(b'new publication')
        staged.chmod(0o600)
        os.replace(staged, self.path)
        proof = publication_observation(self.path, original, descriptor, b'original public fixture')
        self.assertTrue(proof['distinct_private_inode'])
        self.assertTrue(proof['original_inode_preserved'])

    def test_overwriting_in_place_does_not_satisfy_atomic_replacement(self):
        descriptor = self.hold()
        original = object_snapshot(self.path)
        self.path.write_bytes(b'changed in place')
        proof = publication_observation(self.path, original, descriptor, b'original public fixture')
        self.assertFalse(proof['distinct_private_inode'])
        self.assertFalse(proof['original_inode_preserved'])

    def test_observation_accepts_input_hardlinks_but_publication_requires_one_link(self):
        alias = self.root / 'alias'
        os.link(self.path, alias)
        observed = object_snapshot(alias)
        self.assertEqual((observed['valid'], observed['kind'], observed['links']), (True, 'regular', 2))
        self.assertEqual(observed, object_snapshot(self.path))
        proof = publication_observation(alias, observed, self.hold(), b'original public fixture')
        self.assertFalse(proof['distinct_private_inode'])

    def test_links_and_fifo_are_observed_without_following_or_reading(self):
        link = self.root / 'link'
        link.symlink_to('absent-target')
        self.assertEqual(object_snapshot(link)['kind'], 'symlink')
        fifo = self.root / 'fifo'
        os.mkfifo(fifo, 0o600)
        self.assertEqual(object_snapshot(fifo)['kind'], 'fifo')
        self.assertEqual(object_snapshot(self.root / 'absent'), {'valid': True, 'kind': 'absent'})

    def test_directory_entry_names_are_hashed_and_entry_changes_are_observed(self):
        original = object_snapshot(self.root)
        secret_name = 'private-entry-name'
        (self.root / secret_name).write_bytes(b'entry')
        changed = object_snapshot(self.root)
        self.assertNotEqual(original, changed)
        self.assertNotIn(secret_name, repr(changed))
        self.assertEqual(changed['entries'], 2)

    def test_sparse_oversize_file_is_refused_before_read(self):
        with self.path.open('wb') as output:
            output.truncate(LIMIT + 1)
        self.assertEqual(object_snapshot(self.path), {'valid': False})
        with self.assertRaisesRegex(ValueError, 'bound'):
            descriptor_snapshot(self.hold())

    def test_descriptor_observation_does_not_change_offset(self):
        descriptor = self.hold()
        os.lseek(descriptor, 3, os.SEEK_SET)
        self.assertEqual(descriptor_snapshot(descriptor), object_snapshot(self.path))
        self.assertEqual(os.lseek(descriptor, 0, os.SEEK_CUR), 3)

    def test_new_world_readable_inode_cannot_satisfy_private_publication(self):
        descriptor = self.hold()
        original = object_snapshot(self.path)
        staged = self.root / 'stage'
        staged.write_bytes(b'new')
        staged.chmod(0o644)
        os.replace(staged, self.path)
        proof = publication_observation(self.path, original, descriptor, b'original public fixture')
        self.assertFalse(proof['distinct_private_inode'])
        self.assertTrue(proof['original_inode_preserved'])
