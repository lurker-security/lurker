import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.macos import macos_fence_payload as payload


class FenceRecords(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.guard = Mock(descriptor=fd, path=str(self.root))

    def test_commit_keeps_wal_live_and_recovery_checks_the_original_record(self):
        with payload.records(self.guard, 'commit') as digest:
            self.assertEqual(digest, payload.DIGEST)
            self.assertGreater((self.root / 'profile.sqlite-wal').stat().st_size, 0)
            with payload.records(self.guard, 'recover') as observed:
                self.assertEqual(observed, digest)
        self.guard.check_descriptor.assert_called()

    def test_unrelated_or_changed_data_cannot_pass_recovery(self):
        with payload.records(self.guard, 'commit'):
            pass
        file = self.root / 'durable record'
        file.write_bytes(payload.PAYLOAD + b'x')
        with self.assertRaises(ValueError), payload.records(self.guard, 'recover'):
            self.fail('changed file admitted')
        file.write_bytes(payload.PAYLOAD)
        db = sqlite3.connect(self.root / 'profile.sqlite')
        db.execute('INSERT INTO committed VALUES (?)', (payload.PAYLOAD,))
        db.commit()
        db.close()
        with self.assertRaises(ValueError), payload.records(self.guard, 'recover'):
            self.fail('extra row admitted')

    def test_fresh_commit_never_follows_an_existing_link(self):
        target = self.root / 'unrelated'
        target.write_bytes(b'unchanged')
        (self.root / 'durable record').symlink_to(target)
        with self.assertRaises(FileExistsError), payload.records(self.guard, 'commit'):
            self.fail('link replaced')
        self.assertEqual(target.read_bytes(), b'unchanged')

    def test_no_acknowledgement_or_early_writer_exit_prohibits_fault(self):
        for digest, code in ((b'', None), (payload.DIGEST.encode(), 0)):
            lifecycle = Mock(volume={}, compiled={}, inputs=Mock(tools={'python': '/python'}, tools_sha256='hash'))
            process = Mock(pid=23)
            process.poll.return_value = code
            with (patch.object(payload, 'sha256_file', return_value='hash'),
                  patch.object(payload.subprocess, 'Popen', return_value=process),
                  patch.object(payload, 'process_identity', return_value='original'),
                  patch.object(payload.select, 'select', return_value=([1], [], [])),
                  patch.object(payload.os, 'read', return_value=digest),
                  self.assertRaises(ValueError), payload.fence_payload(lifecycle, 'commit')):
                self.fail('fault authorized without a live committed writer')
            process.stdin.close.assert_called_once()
            process.wait.assert_called_once_with(timeout=15)
