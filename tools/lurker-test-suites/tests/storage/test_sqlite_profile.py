"""Real SQLite workload controls; these do not qualify an encrypted product mount."""

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from lurker_lab.suites.storage.sqlite_profile import run_sqlite_profile, sqlite_profile_actions


SUITE_SOURCE = Path(__file__).resolve().parents[2] / "src"


class SQLiteProfileControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.database = Path(temporary.name) / 'generated-profile.sqlite'

    def phase(self, phase):
        result = run_sqlite_profile(sqlite3.connect(self.database, timeout=1), phase)
        self.assertTrue(result['connection_closed'])
        self.assertFalse(result['product_qualification'])
        return result

    def test_separate_native_processes_preserve_both_committed_rows_after_close(self):
        code = ('import json,sqlite3,sys;from lurker_lab.suites.storage.sqlite_profile import run_sqlite_profile;'
                'print(json.dumps(run_sqlite_profile(sqlite3.connect(sys.argv[1],timeout=1),sys.argv[2])))')
        for phase in ('write', 'append', 'verify'):
            output = subprocess.check_output([sys.executable, '-B', '-c', code, str(self.database), phase],
                                             cwd=SUITE_SOURCE, text=True)
            result = json.loads(output)
            self.assertEqual(result['status'], 'PASS')
            self.assertIsNone(result['first_failure'])
            self.assertTrue(result['connection_closed'])
            self.assertEqual([row['id'] for row in result['actions']], list(sqlite_profile_actions(phase)))
            self.assertTrue(all(row['status'] == 'PASS' for row in result['actions']))
        connection = sqlite3.connect(self.database)
        try:
            self.assertEqual(connection.execute('SELECT id, value FROM profile ORDER BY id').fetchall(),
                             [(1, 'first'), (2, 'second')])
            self.assertEqual(connection.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
        finally:
            connection.close()

    def test_changed_first_row_fails_before_append_and_is_not_repaired(self):
        self.assertEqual(self.phase('write')['status'], 'PASS')
        connection = sqlite3.connect(self.database)
        connection.execute("UPDATE profile SET value='changed' WHERE id=1")
        connection.commit()
        connection.close()
        result = self.phase('append')
        self.assertEqual((result['status'], result['first_failure']), ('FAIL', 'initial-rows'))
        self.assertNotIn('insert-second', [row['id'] for row in result['actions']])
        connection = sqlite3.connect(self.database)
        try:
            self.assertEqual(connection.execute('SELECT id, value FROM profile').fetchall(), [(1, 'changed')])
        finally:
            connection.close()

    def test_an_extra_row_or_schema_cannot_pass_the_fixed_profile(self):
        self.phase('write')
        connection = sqlite3.connect(self.database)
        connection.execute("INSERT INTO profile VALUES (3, 'unexpected')")
        connection.commit()
        connection.close()
        self.assertEqual(self.phase('append')['first_failure'], 'initial-rows')
        connection = sqlite3.connect(self.database)
        connection.execute('CREATE TABLE unrelated (id INTEGER)')
        connection.commit()
        connection.close()
        self.assertEqual(self.phase('append')['first_failure'], 'original-schema')

    def test_lost_wal_mode_is_reported_without_reenabling_it(self):
        self.phase('write')
        connection = sqlite3.connect(self.database)
        self.assertEqual(connection.execute('PRAGMA journal_mode=DELETE').fetchone(), ('delete',))
        connection.close()
        self.assertEqual(self.phase('append')['first_failure'], 'wal-mode')
        connection = sqlite3.connect(self.database)
        try:
            self.assertEqual(connection.execute('PRAGMA journal_mode').fetchone(), ('delete',))
        finally:
            connection.close()

    def test_memory_database_has_no_wal_and_closing_preserves_the_first_failure(self):
        connection = sqlite3.connect(':memory:')
        result = run_sqlite_profile(connection, 'write')
        self.assertEqual((result['status'], result['first_failure']), ('FAIL', 'wal-mode'))
        self.assertTrue(result['connection_closed'])
        self.assertEqual(result['actions'][-1]['id'], 'wal-mode')
        self.assertEqual(result['shutdown']['id'], 'connection-closed')
        self.assertEqual(result['shutdown']['status'], 'PASS')
        with self.assertRaises(sqlite3.ProgrammingError): connection.execute('SELECT 1')

    def test_existing_database_is_never_dropped_or_replaced_on_a_repeated_write(self):
        self.phase('write')
        self.assertEqual(self.phase('write')['first_failure'], 'original-schema')
        self.assertEqual(self.phase('append')['status'], 'PASS')
        self.assertEqual(self.phase('verify')['status'], 'PASS')

    def test_attached_database_and_open_transaction_are_refused(self):
        connection = sqlite3.connect(self.database)
        connection.execute("ATTACH DATABASE ':memory:' AS other")
        result = run_sqlite_profile(connection, 'write')
        self.assertEqual(result['first_failure'], 'main-database-only')
        connection = sqlite3.connect(self.database)
        try:
            for phase in ('unknown', 'write'):
                if phase == 'write': connection.execute('BEGIN')
                with self.assertRaises(ValueError): run_sqlite_profile(connection, phase)
            self.assertTrue(connection.in_transaction)
        finally:
            connection.close()

    def test_mount_refusal_keeps_the_failed_prefix_and_still_closes_the_original_connection(self):
        connection = sqlite3.connect(self.database)
        calls = []
        def check():
            calls.append(len(calls))
            if len(calls) == 2: raise ValueError('original mount changed')
            return {'mount_id': 'original'}
        result = run_sqlite_profile(connection, 'write', check=check)
        self.assertEqual(result['first_failure'], 'main-database-only')
        self.assertEqual(len(result['actions']), 1)
        self.assertEqual(result['actions'][0]['status'], 'FAIL')
        self.assertTrue(result['connection_closed'])
        self.assertEqual(len(calls), 2)
        with self.assertRaises(sqlite3.ProgrammingError): connection.execute('SELECT 1')

    def test_journal_intent_precedes_sql_and_a_recording_failure_still_closes_the_database(self):
        events = []
        connection = sqlite3.connect(self.database)
        def publish(result):
            events.append(json.loads(json.dumps(result)))
            if result['actions'][-1] == {'id': 'insert-first', 'status': 'RUNNING'}:
                raise OSError('journal unavailable')
        result = run_sqlite_profile(connection, 'write', publish=publish)
        self.assertEqual(result['first_failure'], 'insert-first')
        self.assertTrue(result['connection_closed'])
        self.assertEqual(result['shutdown']['status'], 'PASS')
        self.assertTrue(any(event['actions'][-1] == {'id': 'insert-first', 'status': 'RUNNING'} for event in events))
        connection = sqlite3.connect(self.database)
        try:
            self.assertEqual(connection.execute('SELECT name FROM sqlite_schema').fetchall(), [])
        finally:
            connection.close()

    def test_case_action_definitions_load_without_a_native_sqlite_runtime(self):
        code = '''import builtins
original=builtins.__import__
def guarded(name,*args,**kwargs):
 if name in {'sqlite3','_sqlite3'}:raise ImportError('SQLite runtime is unavailable')
 return original(name,*args,**kwargs)
builtins.__import__=guarded
from lurker_lab.suites.storage.sqlite_profile import sqlite_profile_actions
from lurker_lab.suites.storage.mounted_sqlite import sqlite_mount_actions
assert sqlite_profile_actions('write') and sqlite_mount_actions('verify')
'''
        subprocess.run([sys.executable, '-B', '-c', code], cwd=SUITE_SOURCE, check=True)
