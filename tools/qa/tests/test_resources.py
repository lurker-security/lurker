"""Real executor and filesystem controls. No installed product is required."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.suites.cases import Case
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.interfaces.private_cleanup import grant_directories, private_payload
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.resources import commands_closed


class ResourceTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        key = key_for('debian', 'A01')
        recipe = dict(key=key, operation='cli-contract', timeout_seconds=2, cleanup='private-files-removed',
                      artifact_kind='installed', assertions=[assertion('exit', 0), assertion('cleanup-complete')])
        row = dict(host='debian', key=key, assertions=['exit', 'cleanup-complete'],
                   recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest())
        plan = dict(schema=3, round='control', deadline=utc_text(utc_now() + timedelta(seconds=60)))
        self.case = Case(plan, row, recipe, '2' * 64, root / 'facts', root / 'work', '3' * 64)
        self.work = self.case.work
        self.journal = self.work / 'resources.json'

    def execute(self, action):
        def procedure(case):
            grant_directories(case, 'home', 'tmp')
            with private_payload(case) as payload:
                (payload / 'secret-name').write_text('secret-bytes')
                action(case)
        return self.case.run(lambda case: execute_child(case, procedure), report_script_errors=True)

    def test_workload_receipt_is_not_a_second_command(self):
        root = self.work / 'mounted-write'
        root.mkdir(mode=0o700)
        intent = dict(phase='write', pid=os.getpid(), mount={'id': 5}, actions=['create'])
        claim = json_bytes(intent | dict(signature='original'))
        receipt = dict(phase='write', mount=intent['mount'], claim_sha256=hashlib.sha256(claim).hexdigest())
        (root / 'intent.json').write_bytes(json_bytes(intent))
        (root / 'claim.json').write_bytes(claim)
        self.assertFalse(commands_closed(self.work))
        for status in ('PASS', 'FAIL'):
            (root / 'result.json').write_bytes(json_bytes(receipt | dict(status=status)))
            self.assertTrue(commands_closed(self.work))
        (root / 'claim.json').write_bytes(json_bytes(intent | dict(signature='replacement')))
        self.assertFalse(commands_closed(self.work))

    def test_allocation_and_removal_run_only_in_the_executor(self):
        parent = os.getpid()
        original = Path.mkdir

        def mkdir(path, *args, **kwargs):
            if path.name in {'payload', 'home', 'tmp'}:
                self.assertEqual(os.getpid(), parent)
            original(path, *args, **kwargs)

        def action(case):
            record = read_json(self.journal)
            self.assertEqual(set(record['trees']), {'payload', 'home', 'tmp'})
            self.assertEqual(record['trees']['payload']['inode'], (self.work / 'payload').stat().st_ino)
            case.check('exit', 0)

        with patch.object(Path, 'mkdir', mkdir):
            result = self.execute(action)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(read_json(self.journal)['phase'], 'closed')
        self.assertFalse((self.work / 'payload').exists())
        for item in [self.journal, *(self.case.result_root / name for name in result['evidence'])]:
            self.assertNotIn(b'secret-', item.read_bytes())

    def test_crash_after_grant_releases_only_owned_files(self):
        result = self.execute(lambda case: os._exit(9))
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertFalse((self.work / 'payload').exists())
        self.assertFalse(self.case.retained)

    def test_group_timeout_fails_and_releases_the_private_grant(self):
        def launch(case):
            argv = [sys.executable, '-I', '-c', 'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)']
            case.command('exit', argv, case.work, {}, observe=lambda _: 0)

        result = self.execute(launch)
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('FAIL', 'timeout', 'clean'))
        command = read_json(self.work / 'exit/result.json')
        self.assertFalse(command['retained'])
        self.assertIsNone(command['exit'])
        self.assertFalse((self.work / 'payload').exists())
        with self.assertRaises(ProcessLookupError):
            os.kill(command['process']['pid'], 0)

    def test_crash_after_command_intent_protects_files(self):
        def launch(case):
            command = case.work / 'incomplete'
            command.mkdir()
            (command / 'intent.json').touch()
            os._exit(2)

        result = self.execute(launch)
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(read_json(self.journal)['phase'], 'retained')
        self.assertTrue((self.work / 'payload' / 'secret-name').exists())

    def test_replacement_blocks_removal_of_all_trees(self):
        def replace(case):
            home = case.work / 'home'
            home.rename(case.work / 'original')
            home.mkdir(mode=0o700)
            (home / 'unrelated').touch()
            case.check('exit', 0)

        result = self.execute(replace)
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertTrue((self.work / 'home' / 'unrelated').exists())
        self.assertTrue((self.work / 'payload' / 'secret-name').exists())

    def test_partial_preparation_does_not_take_an_existing_path(self):
        (self.work / 'tmp').mkdir(mode=0o700)
        (self.work / 'tmp' / 'unrelated').touch()
        result = self.execute(None)
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertTrue((self.work / 'tmp' / 'unrelated').exists())

    def test_cleanup_failure_preserves_the_product_failure(self):
        with patch('shutil.rmtree', side_effect=OSError):
            result = self.execute(lambda case: case.check('exit', 8))
        self.assertEqual((result['reason'], result['cleanup']), ('assertion', 'retained'))
        self.assertEqual([step['observed'] for step in result['steps']], [8])
