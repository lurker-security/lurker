import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.linux.linux_file_publication import (CLOSE_WRITE, CREATE, DELETE, INOTIFY_EVENT, ISDIR, MODIFY, MOVED_TO,
                                                      OVERFLOW, ReplacementWatch, publish_events)
from lurker_lab.suites.linux.linux_force import fresh_source_names


def event(leaf, mask, cookie=0, descriptor=3):
    padded = leaf + b'\0' * (4 - len(leaf) % 4)
    return INOTIFY_EVENT.pack(descriptor, mask, cookie, len(padded)) + padded


class FilePublicationTests(unittest.TestCase):
    def test_replacement_requires_one_rename_from_a_private_directory(self):
        stage = b'.lurker-vault-D4x19T'
        created = event(stage, CREATE | ISDIR)
        moved = event(b'image', MOVED_TO, 5)
        deleted = event(stage, DELETE | ISDIR)
        valid = created + moved + deleted
        self.assertTrue(publish_events(valid, 3, b'image'))
        close = event(b'image', CLOSE_WRITE)
        self.assertTrue(publish_events(created + moved + close + deleted, 3, b'image'))
        self.assertTrue(publish_events(valid + close, 3, b'image'))
        for data in (created + close + moved + deleted, valid + close * 2, moved, created + moved, moved + deleted, valid + event(b'image', MODIFY),
                     created + event(b'image', MODIFY) + moved + deleted, created + moved * 2 + deleted,
                     created + event(b'image', MOVED_TO) + deleted, created + moved + event(stage, DELETE),
                     created + moved + event(stage[:-1] + b'A', DELETE | ISDIR),
                     valid.replace(b'.lurker-vault-', b'.lurker-fault-')):
            self.assertFalse(publish_events(data, 3, b'image'))
        for data in (valid[:-1], valid + event(b'', OVERFLOW, descriptor=-1)):
            with self.assertRaises(ValueError):
                publish_events(data, 3, b'image')

    @unittest.skipUnless(os.path.isdir('/proc/self/fd') and os.uname().sysname == 'Linux', 'requires Linux inotify')
    def test_native_inotify_reports_write_then_atomic_rename(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            target = parent / 'image'
            target.write_bytes(b'original')
            descriptor = os.open(parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                with ReplacementWatch(descriptor) as watch:
                    self.assertEqual(os.listdir(descriptor), ['image'])
                    directory = parent / '.lurker-vault-H025yb'
                    directory.mkdir(mode=0o700)
                    stage = directory / 'container'
                    with stage.open('wb') as output:
                        output.write(b'replacement')
                        output.flush()
                        os.replace(stage, target)
                    directory.rmdir()
                    self.assertTrue(watch.published('image'))
                    self.assertTrue(any(event['mask'] == CLOSE_WRITE for event in watch.observations))
                    self.assertNotIn('H025yb', str(watch.observations))
                    self.assertEqual(fresh_source_names(descriptor), {'image'})
            finally:
                os.close(descriptor)
