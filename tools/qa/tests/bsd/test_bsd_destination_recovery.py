"""Check a private V07 marker with no host or product command."""

import fcntl
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lurker_lab.suites.bsd.bsd_case_recovery import SENTINEL, verify_destination


class DestinationRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.work / 'payload'
        self.root.mkdir(mode=0o700)
        self.path = self.root / 'existing-container'
        self.path.touch(mode=0o600)
        self.path.write_bytes(SENTINEL)

    def verify(self):
        return verify_destination(self.work, os.getuid(), SENTINEL)

    def test_only_the_original_bytes_and_user_match(self):
        self.assertTrue(self.verify())
        self.assertFalse(verify_destination(self.work, os.getuid() + 1, SENTINEL))
        self.path.write_bytes(b'X' * len(SENTINEL))
        self.assertFalse(self.verify())

    def test_refusal_requires_the_original_inode_and_timestamps(self):
        info = self.path.stat()
        original = dict(device=info.st_dev, inode=info.st_ino, gid=info.st_gid,
                        mtime_ns=info.st_mtime_ns, ctime_ns=info.st_ctime_ns)
        self.assertTrue(verify_destination(self.work, os.getuid(), SENTINEL, original))
        for key, value in original.items():
            with self.subTest(field=key):
                self.assertFalse(verify_destination(self.work, os.getuid(), SENTINEL, original | {key: value+1}))

    def test_another_file_link_or_lease_stops_release(self):
        other = self.work / 'elsewhere'
        other.hardlink_to(self.path)
        self.assertFalse(self.verify())
        other.unlink()
        with self.path.open('rb') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.verify()
        (self.root / 'extra').touch()
        self.assertFalse(self.verify())
        self.assertEqual(self.path.read_bytes(), SENTINEL)

    def test_a_redirected_parent_never_matches(self):
        temporary = self.root.rename(self.work / 'copy')
        self.root.symlink_to(temporary)
        self.assertFalse(self.verify())
