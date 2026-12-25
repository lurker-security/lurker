from datetime import timedelta
import hashlib
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.suites.cases import Case
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.linux.linux_folder_recovery import (
    LinuxWorkerLoss, close_observation, linux_folder_recovery_recipe,
)
from lurker_lab.suites.worker import required_capabilities, required_tools


class LinuxFolderRecoveryTests(unittest.TestCase):
    def test_recovery_requires_native_fuse_and_the_installed_candidate(self):
        recipe = linux_folder_recovery_recipe('debian', 'cryfs')
        self.assertEqual(required_capabilities(recipe), {'fuse.device-access'})
        self.assertEqual(required_tools(recipe), {'python'})
        self.assertEqual(recipe['artifact_kind'], 'installed')
        self.assertEqual(recipe['requires'][0].split('/')[:2], ['debian', 'B05'])

    def test_failed_close_must_explain_the_exit(self):
        expected = dict(close_error=True, exit_explained=True)
        for message in (b"signal Some(9)", b"Backend exit result is unavailable"):
            self.assertEqual(close_observation(b"Directory backend close failed. " + message), expected)
        self.assertFalse(close_observation(b"backend close failed. signal Some(1)")['exit_explained'])
        self.assertFalse(close_observation(b"signal Some(9)")['close_error'])

    def run_case(self, fault, *, in_home=False):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        recipe = linux_folder_recovery_recipe('debian', 'cryfs')
        row = dict(key=recipe['key'], host='debian', assertions=[a['id'] for a in recipe['assertions']],
                   recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest())
        plan = dict(schema=3, round='control', deadline=utc_text(utc_now() + timedelta(seconds=40)))
        case = Case(plan, row, recipe, 'a'*64, root / 'facts', root / 'work', 'b'*64)
        life = LinuxWorkerLoss.__new__(LinuxWorkerLoss)
        life.case, life.identity = case, SimpleNamespace(host_id='debian', uid=os.getuid())
        life.transaction, life.backend, life.environment = '1'*32, 'cryfs', {'PATH': '/usr/bin:/bin'}
        life.backing_parent = case.work / 'payload' / 'lurker-folder-crash-cryfs-abc'
        life.private_trees, life.state, life.cipher, life.vault = ('payload',), {}, None, None
        table = case.work / 'mounted'
        life.inventory = lambda *a, **k: {'valid': True}
        life.storage_restored = lambda before, after: before == after
        life.mounted, life.session_remains = table.exists, table.exists
        life.adapter = SimpleNamespace(directory_state=lambda *args: dict(mounted=table.exists(), sessions=int(table.exists())),
                                       directory_processes=lambda *args: [101, 102],
                                       process=lambda *_: {'absent': True})
        life.observe_mount = lambda: {'mountpoint': str(life.point), 'mount_id': table.read_text()}
        life.session_root = lambda: root
        life.session_binding = lambda: {'name': 'session-101-1', 'worker': {'pid': 101}, 'monitor': {'pid': 102}}
        life.cli = str(root / 'close')
        Path(life.cli).write_text(f"#!{sys.executable}\nimport os,sys\nos.unlink('mounted')\n"
                                  f"if {in_home} and len(sys.argv) == 3 and sys.argv[1] == 'unmount':\n"
                                  " for name in ('durable data','profile.sqlite'):\n"
                                  "  os.replace(os.path.join(sys.argv[2],name),os.path.join('payload',name))\n"
                                  "if '--method' in sys.argv and 'vault' == os.path.basename(sys.argv[-1]):\n"
                                  " print('Directory backend close failed. signal Some(9)')\n sys.exit(1)\n")
        Path(life.cli).chmod(0o700)
        parent = os.getpid()

        def terminal(label, action, operands, secret):
            self.assertNotEqual(os.getpid(), parent)
            if action == 'create':
                life.vault.mkdir(mode=0o700)
            else:
                table.write_text(label)
            life.case.check(label + '-terminal-protocol', True)
            life.case.check(label + '-exit', 0)

        def interrupt(binding, mount):
            self.assertEqual(os.getpid(), parent)
            value = (life.point / 'durable data').read_bytes()
            if fault == 'missing-file':
                (life.point / 'durable data').unlink()
                return 9
            if fault == 'missing-database':
                return 9
            connection = sqlite3.connect(life.point / 'profile.sqlite')
            try:
                connection.execute('CREATE TABLE committed (id INTEGER PRIMARY KEY, value BLOB)')
                connection.execute('INSERT INTO committed VALUES (1, ?)', (b'changed' if fault else value,))
                connection.commit()
            finally:
                connection.close()
            return 9

        life.terminal, life.interrupt_worker = terminal, interrupt

        def prepare(current):
            life.point = vars(current).get('fuse_parent', life.backing_parent) / 'mounted vault'
            if in_home:
                self.assertTrue(life.point.is_relative_to(root / '.lurker-test'))
                self.assertTrue(life.backing_parent.is_relative_to(case.work))
            current.check('installed-artifact-match', True)
            current.check('linux-recovery-runtime-ready', True)
            life.run()

        with patch('lurker_lab.suites.linux.linux_folder_recovery.installed_package_unchanged',
                   return_value={'admin_owned': True, 'bytes_match': True}):
            context = dict(test_in_home=True, state={'installed': {'sha256': 'b'*64}}) if in_home else None
            with patch('lurker_lab.suites.linux.fuse_mounts.pwd') as login:
                login.getpwuid.return_value.pw_dir = str(root)
                result = case.run(lambda c: execute_child(c, prepare, context=context), report_script_errors=True)
        if in_home:
            self.assertEqual(list((root / '.lurker-test').iterdir()), [])
        self.assertFalse(table.exists())
        self.assertFalse((case.work / 'payload').exists())
        grant = read_json(case.work / 'resources.json')
        self.assertTrue(grant['directory']['interruption']['released'])
        self.assertEqual(grant['phase'], 'closed')
        return result

    def test_home_fuse_policy_only_moves_the_mountpoint(self):
        result = self.run_case(False, in_home=True)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))

    def test_reopen_and_failed_readback_both_release_the_private_grant(self):
        result = self.run_case(False)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        result = self.run_case(True)
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(result['steps'][-1]['id'], 'committed-row')

    def test_missing_data_fails_the_readback_step_and_releases_the_grant(self):
        for fault, step, code in [('missing-file', 'reopened-file', None),
                                  ('missing-database', 'database-integrity', 'SQLITE_CANTOPEN')]:
            result = self.run_case(fault)
            self.assertEqual((result['status'], result['reason'], result['cleanup']), ('FAIL', 'assertion', 'clean'))
            self.assertEqual(result['steps'][-1]['id'], step)
            self.assertEqual(result['steps'][-1]['observed']['sqlite'], code)
