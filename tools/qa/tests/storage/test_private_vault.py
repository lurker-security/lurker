"""Check that the executor owns private vault resources across child exits."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.suites.cases import Case
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.linux import linux_userspace_veracrypt as driver
from lurker_lab.suites.planning.catalog import assertion, key_for


class PrivateVaultTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.pid = os.getpid()
        self.table = self.root / 'table'
        self.alive = False
        self.events = []
        self.enterContext(patch.object(driver, 'IMAGE_BYTES', 0))
        self.enterContext(patch.object(driver, 'installed_candidate', return_value='inert'))
        self.enterContext(patch.object(driver, 'userspace_directory', return_value=self.root))
        self.enterContext(patch.object(driver, 'mount_at', side_effect=lambda _: 'mount' if self.table.exists() else None))
        self.enterContext(patch.object(driver, 'no_private_sessions', return_value=True))
        self.enterContext(patch.object(driver, 'worker_alive', side_effect=lambda _: self.alive))
        key = key_for('debian', 'V04')
        checks = [assertion('native-inventory-readable'), assertion('payload'), assertion('cleanup-complete')]
        recipe = dict(key=key, operation=driver.OPERATION, timeout_seconds=5, cleanup='release-owned-storage',
                      artifact_kind='installed', assertions=checks)
        row = dict(host='debian', key=key, assertions=[item['id'] for item in checks],
                   recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest())
        plan = dict(schema=3, round='control', deadline=utc_text(utc_now() + timedelta(seconds=30)))
        self.case = Case(plan, row, recipe, '1' * 64, self.root / 'facts', self.root / 'work', '2' * 64)
        self.case.cleanup_operation = self.close

    def mount(self, *args, **kwargs):
        self.assertEqual(os.getpid(), self.pid)
        self.events.append('observe')
        self.vault.session = {'mount_id': 23, 'raw_mount_id': 22, 'workers': [{'pid': 2, 'start_time': 17}]}
        return {'id': self.table.read_text()}

    def close(self, *args, **kwargs):
        self.assertEqual(os.getpid(), self.pid)
        self.events.append('close')
        self.table.unlink()
        return {'status': 'completed', 'exit': 0}

    def execute(self, fault):
        def exercise():
            self.assertNotEqual(os.getpid(), self.pid)
            vault = self.vault
            vault.source.touch(mode=0o600)
            vault.bind_source()
            self.table.write_text('original')
            if fault == 'exit':
                os._exit(9)
            vault.observe('write')
            if fault == 'replaced':
                self.table.write_text('foreign')
            if fault == 'changed-parent':
                vault.target.parent.rename(self.root / 'prior')
                vault.target.parent.mkdir(mode=0o700)
            if fault == 'open':
                self.table.unlink()
                self.assertTrue(vault.released('closed'))
            vault.case.check('payload', fault == 'open')

        def prepare(case):
            self.vault = driver.UserspaceVault(case, SimpleNamespace(environment={}), SimpleNamespace(uid=os.getuid()), {})
            self.vault.inventory = lambda *a, **kw: {'valid': True}
            self.vault.read_mount = self.mount
            self.vault.exercise = exercise
            driver.run_user_vault(self.vault)

        return self.case.run(lambda case: execute_child(case, prepare), report_script_errors=True)

    def test_clean_exit_requires_the_native_release(self):
        result = self.execute('open')
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(self.events, ['observe'])
        self.assertFalse(self.vault.source.exists())

    def test_child_exit_before_the_session_observation(self):
        result = self.execute('exit')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(self.events, ['observe', 'close'])

    def test_session_and_workers_are_in_the_executor_grant(self):
        self.alive = True
        result = self.execute('failed')
        self.assertEqual((result['reason'], result['cleanup']), ('assertion', 'retained'))
        record = read_json(self.case.work / 'resources.json')
        self.assertEqual(record['sessions'][0]['source'], str(self.vault.source))
        self.assertEqual(record['sessions'][0]['status'], 'open')
        self.assertEqual(record['sessions'][0]['mount_id'], 'original')
        grant = record['vault']
        self.assertEqual(grant['session'], self.vault.session)
        self.assertEqual(grant['image']['inode'], self.vault.source.stat().st_ino)
        self.assertEqual(self.events, ['observe', 'observe', 'close'])

    def test_changed_parent_prevents_all_further_operations(self):
        self.assertEqual(self.execute('changed-parent')['cleanup'], 'retained')
        self.assertEqual(self.events, ['observe'])

    def test_changed_mount_blocks_close(self):
        self.assertEqual(self.execute('replaced')['cleanup'], 'retained')
        self.assertEqual(self.table.read_text(), 'foreign')
        self.assertEqual(self.events, ['observe', 'observe'])
