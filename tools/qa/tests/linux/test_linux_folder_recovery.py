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
from lurker_lab.suites.directories.session_program import session_program
from lurker_lab.suites.linux.linux_folder_recovery import (
    LinuxWorkerLoss, close_observation, early_failure_request, linux_folder_recovery_recipe, unused_folder,
)
from lurker_lab.suites.worker import required_capabilities, required_tools


class LinuxFolderRecoveryTests(unittest.TestCase):
    def test_recovery_requires_native_fuse_and_the_installed_candidate(self):
        recipe = linux_folder_recovery_recipe('debian', 'cryfs')
        self.assertEqual(required_capabilities(recipe), {'fuse.device-access'})
        self.assertEqual(required_tools(recipe), {'python'})
        self.assertEqual(recipe['artifact_kind'], 'installed')
        self.assertEqual(recipe['requires'][0].split('/')[:2], ['debian', 'B05'])

    def test_failed_create_requires_the_original_directory_and_no_later_action(self):
        job = Path("/private/job")
        report = {"retained": str(job / "lurker-folder-crash-cryfs-012abc_d"),
                  "os": "Linux", "backend": "cryfs", "status": "failed", "source_commit": "commit",
                  "cli_sha256": "digest", "failed_stage": "create", "error": "create exit=1: refused",
                  "ordinary_cleanup_exit": 1,
                  "ordinary_cleanup_error": "lurker: Target must identify exactly one directory session owned by you.\n"}

        def check(change):
            return early_failure_request(job, report | change, "cryfs", 1001, "commit", "digest")

        self.assertEqual(check({})["root"], report["retained"])
        mount = report | dict(failed_stage="mount", backend="cryptomator", error="mount exit=1: refused",
                              retained=report["retained"].replace("cryfs", "cryptomator"))
        self.assertEqual(early_failure_request(job, mount, "cryptomator", 1001, "commit", "digest")["phase"], "mount")
        for change in ({"retained": report["retained"].replace("job", "other")}, {"backend": "other"},
                       {"cli_sha256": "other"}, {"failed_stage": "mount"}, {"killed": {}},
                       {"ordinary_cleanup_error": "Timed out"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(change)

    def test_private_source_survives_and_a_mount_or_session_stops_release(self):
        with (tempfile.TemporaryDirectory() as temp,
              patch("lurker_lab.suites.linux.linux_folder_recovery.case_sessions", return_value=[]) as sessions,
              patch.object(Path, "read_text", return_value="unrelated") as mountinfo):
            root = Path(temp).resolve()
            source = root / "encrypted vault"
            source.mkdir(mode=0o700)
            request = {"uid": os.getuid(), "root": str(root), "phase": "create"}
            self.assertEqual(unused_folder(request), {"clean": True, "preserved": str(source)})
            self.assertTrue(source.is_dir())
            compile(session_program(unused_folder), "folder-check", "exec")
            sessions.return_value = [{}]
            with self.assertRaisesRegex(ValueError, "session"):
                unused_folder(request)
            sessions.return_value = []
            mountinfo.return_value = str(root) + "/mounted\\040vault"
            with self.assertRaisesRegex(ValueError, "mount"):
                unused_folder(request)
            mountinfo.return_value = "unrelated"
            point = root / "mounted vault"
            point.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "other output"):
                unused_folder(request)
            request["phase"] = "mount"
            self.assertTrue(unused_folder(request)["clean"])
            (point / "unknown").touch()
            with self.assertRaisesRegex(ValueError, "other output"):
                unused_folder(request)
            source.chmod(0o755)
            with self.assertRaisesRegex(ValueError, "mode changed"):
                unused_folder(request)

    def test_failed_close_must_explain_the_exit(self):
        expected = dict(close_error=True, exit_explained=True)
        for message in (b"signal Some(9)", b"Backend exit result is unavailable"):
            self.assertEqual(close_observation(b"Directory backend close failed. " + message), expected)
        self.assertFalse(close_observation(b"backend close failed. signal Some(1)")['exit_explained'])
        self.assertFalse(close_observation(b"signal Some(9)")['close_error'])

    def run_case(self, fault):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        recipe = linux_folder_recovery_recipe('debian', 'cryfs')
        row = dict(key=recipe['key'], host='debian', assertions=[a['id'] for a in recipe['assertions']],
                   recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest())
        plan = dict(schema=3, round='control', deadline=utc_text(utc_now() + timedelta(seconds=40)))
        case = Case(plan, row, recipe, 'a'*64, root / 'facts', root / 'work', 'b'*64)
        life = LinuxWorkerLoss.__new__(LinuxWorkerLoss)
        life.case, life.identity = case, SimpleNamespace(host_id='debian', uid=os.getuid())
        life.transaction, life.backend, life.environment = '1'*32, 'cryfs', {'PATH': '/usr/bin:/bin'}
        life.point = case.work / 'payload' / 'lurker-folder-crash-cryfs-abc' / 'mounted vault'
        life.private_trees, life.state, life.cipher, life.vault = ('payload',), {}, None, None
        table = case.work / 'mounted'
        life.inventory = lambda *a, **k: {'valid': True}
        life.storage_restored = lambda before, after: before == after
        life.mounted, life.session_remains = table.exists, table.exists
        life.adapter = SimpleNamespace(directory_state=lambda *args: dict(mounted=table.exists(), sessions=int(table.exists())),
                                       directory_processes=lambda *args: [101, 102])
        life.observe_mount = lambda: {'mountpoint': str(life.point), 'mount_id': table.read_text()}
        life.session_root = lambda: root
        life.session_binding = lambda: {'name': 'session-101-1', 'worker': {'pid': 101}, 'monitor': {'pid': 102}}
        life.cli = str(root / 'close')
        Path(life.cli).write_text(f"#!{sys.executable}\nimport os,sys\nos.unlink('mounted')\n"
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
            current.check('installed-artifact-match', True)
            current.check('linux-recovery-runtime-ready', True)
            life.run()

        with patch('lurker_lab.suites.linux.linux_folder_recovery.installed_package_unchanged',
                   return_value={'admin_owned': True, 'bytes_match': True}):
            result = case.run(lambda parent_case: execute_child(parent_case, prepare), report_script_errors=True)
        self.assertFalse(table.exists())
        self.assertFalse((case.work / 'payload').exists())
        grant = read_json(case.work / 'resources.json')
        self.assertTrue(grant['directory']['interruption']['released'])
        self.assertEqual(grant['phase'], 'closed')
        return result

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
