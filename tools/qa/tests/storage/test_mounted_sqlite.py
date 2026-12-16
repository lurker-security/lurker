"""Real SQLite with an inert mount boundary; no encrypted product qualification."""

import json
import os
from pathlib import Path
import platform
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, payload_journal_path
from lurker_lab.suites.storage.mounted_sqlite import DATABASE, run_mounted_sqlite, sqlite_mount_actions
from lurker_lab.suites.storage.payload_files import PAYLOAD_DIRECTORY


class MountedSQLiteControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.mount = self.root/'mount'
        self.mount.mkdir(mode=0o700)
        self.expected = {'system': platform.system(), 'mountpoint': str(self.mount), 'readonly': False}
        self.enterContext(patch('lurker_lab.suites.storage.mounted_identity.mounted_identity', return_value=self.expected))
        self.guard = MountGuard(str(self.mount), self.expected, os.getuid())
        self.addCleanup(self.guard.close)
        self.guard.check_descriptor = Mock(side_effect=lambda fd, writable=False: mount_root_metadata(os.fstat(fd)))
        def boundary(guard, path):
            if Path(path).is_relative_to(self.mount): return payload_journal_path(guard, path)
            return Path(path)
        self.enterContext(patch('lurker_lab.suites.storage.mounted_sqlite.payload_journal_path', side_effect=boundary))

    def phase(self, phase, expected=None, name=None):
        return run_mounted_sqlite(self.guard, phase, self.root/(name or phase), expected)

    def test_all_three_phases_keep_file_identities_and_close_database_before_completion(self):
        expected = None
        for phase in ('write', 'append', 'verify'):
            result = self.phase(phase, expected)
            self.assertEqual(result['status'], 'PASS')
            self.assertEqual([entry['id'] for entry in result['actions']], list(sqlite_mount_actions(phase)))
            self.assertTrue(all(entry['status'] == 'PASS' for entry in result['actions']))
            self.assertTrue(result['sql']['connection_closed'])
            if expected is not None: self.assertEqual(result['profile_identity'], expected)
            expected = result['profile_identity']
            self.assertEqual(json.loads((self.root/phase/'result.json').read_bytes()), result)
            self.assertEqual({p.name for p in (self.mount/PAYLOAD_DIRECTORY).iterdir()}, {DATABASE})

    def test_replaced_database_refuses_before_sql_and_preserves_both_files(self):
        original = self.phase('write')['profile_identity']
        database = self.mount/PAYLOAD_DIRECTORY/DATABASE
        saved = self.root/'original.sqlite'
        database.rename(saved)
        database.write_bytes(b'foreign replacement')
        database.chmod(0o600)
        with self.assertRaises(PayloadFailure) as failure: self.phase('append', original)
        self.assertEqual(failure.exception.receipt['first_failure'], 'bind-profile-file')
        self.assertEqual(database.read_bytes(), b'foreign replacement')
        self.assertTrue(saved.exists())

    def test_symlink_hardlink_and_unexpected_entries_never_reach_sqlite(self):
        identity = self.phase('write')['profile_identity']
        database = self.mount/PAYLOAD_DIRECTORY/DATABASE
        saved = self.root/'saved.sqlite'
        database.rename(saved)
        database.symlink_to(saved)
        with self.assertRaises(PayloadFailure): self.phase('append', identity, 'symlink')
        database.unlink()
        os.link(saved, database)
        with self.assertRaises(PayloadFailure): self.phase('append', identity, 'hardlink')
        database.unlink()
        saved.rename(database)
        extra = database.with_name('unexpected')
        extra.write_bytes(b'preserve')
        with self.assertRaises(PayloadFailure): self.phase('append', identity, 'extra')
        self.assertEqual(extra.read_bytes(), b'preserve')

    def test_changed_rows_keep_the_first_sql_failure_and_do_not_insert_second(self):
        identity = self.phase('write')['profile_identity']
        connection = sqlite3.connect(self.mount/PAYLOAD_DIRECTORY/DATABASE)
        connection.execute("UPDATE profile SET value='changed'")
        connection.commit()
        connection.close()
        with self.assertRaises(PayloadFailure) as caught: self.phase('append', identity)
        value = caught.exception.receipt
        self.assertEqual(value['first_failure'], 'sql-initial-rows')
        self.assertEqual(value['actions'][-1]['status'], 'FAIL')
        self.assertTrue(value['sql']['connection_closed'])
        self.assertEqual(value['sql']['shutdown']['status'], 'PASS')
        self.assertEqual(json.loads((self.root/'append/result.json').read_bytes()), value)

    def test_immutable_journal_and_existing_profile_are_preserved(self):
        self.phase('write')
        before = (self.root/'write/result.json').read_bytes()
        with self.assertRaises(FileExistsError): self.phase('write')
        self.assertEqual((self.root/'write/result.json').read_bytes(), before)
        with self.assertRaises(PayloadFailure): self.phase('write', name='second-write')

    def test_wrong_profile_and_journal_on_test_mount_are_refused(self):
        with self.assertRaises(ValueError): self.phase('write', {'foreign': True})
        with self.assertRaises(ValueError): self.phase('append')
        with self.assertRaises(ValueError): run_mounted_sqlite(self.guard, 'write', self.mount/'journal')
        self.assertFalse((self.mount/PAYLOAD_DIRECTORY).exists())
