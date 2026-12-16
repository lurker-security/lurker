import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.linux.linux_file_publication import (CLOSE_WRITE, CREATE, INOTIFY_EVENT, MODIFY, MOVED_FROM, MOVED_TO,
                                                      OVERFLOW, ReplacementWatch, publish_events)
from lurker_lab.suites.linux.linux_force import fresh_source_names


def event(leaf, mask, cookie=0, descriptor=3):
    padded = leaf + b'\0' * (4 - len(leaf) % 4)
    return INOTIFY_EVENT.pack(descriptor, mask, cookie, len(padded)) + padded


class FilePublicationTests(unittest.TestCase):
    def test_replacement_requires_one_paired_rename_after_the_stage_has_closed(self):
        stage = b'.image.lurker-tmp-12-123456789-0'
        written = event(stage, CLOSE_WRITE)
        moved = event(stage, MOVED_FROM, 5) + event(b'image', MOVED_TO, 5)
        self.assertTrue(publish_events(written + moved, 3, b'image', 12))
        for data in (moved, written + moved + event(b'image', MODIFY), event(b'image', CREATE) + written + moved,
                     written + event(stage, MOVED_FROM, 6) + event(b'image', MOVED_TO, 5)):
            self.assertFalse(publish_events(data, 3, b'image', 12))
        self.assertFalse(publish_events(written + moved, 3, b'image', 13))
        for data in (written + moved[:-1], written + moved + event(b'', OVERFLOW, descriptor=-1)):
            with self.assertRaises(ValueError):
                publish_events(data, 3, b'image', 12)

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
                    stage = parent / f'.image.lurker-tmp-{os.getpid()}-123456789-0'
                    stage.write_bytes(b'replacement')
                    os.replace(stage, target)
                    self.assertTrue(watch.published('image', os.getpid()))
                    self.assertEqual(fresh_source_names(descriptor), {'image'})
            finally:
                os.close(descriptor)
