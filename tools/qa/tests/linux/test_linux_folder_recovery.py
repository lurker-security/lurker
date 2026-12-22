import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.directories.session_program import session_program
from lurker_lab.suites.linux.linux_folder_recovery import (
    PAYLOAD_DIGEST, early_failure_request, linux_folder_recovery_recipe, recovery_matches, unused_folder,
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

    def test_receipt_requires_a_fixed_payload_and_a_verified_failed_close(self):
        product, cli = '2' * 40, '3' * 64
        report = {'status': 'passed', 'backend': 'cryfs', 'os': 'Linux', 'kernel': '6.12',
                  'source_commit': product, 'cli_sha256': cli, 'committed_sha256': PAYLOAD_DIGEST,
                  'fsync_complete': True, 'wal': 'FULL/uncheckpointed-before-kill', 'repair': False,
                  'killed': {'pid': 900, 'uid': 1001, 'birth': '105', 'signal': 'SIGKILL', 'pidfd': True},
                  'normal_close_exit': 1, 'unclean_close_reported': True, 'backend_terminal_result': 'signaled',
                  'runtime_removed': True,
                  'backend_exit_signal': signal.SIGKILL}
        inputs = ('cryfs', 1001, '6.12', product, cli)
        self.assertTrue(recovery_matches(report, *inputs))
        for change in ({'normal_close_exit': 0}, {'committed_sha256': '0' * 64}, {'backend_exit_signal': 0},
                       {'runtime_removed': False},
                       {'killed': report['killed'] | {'birth': '0'}}):
            with self.subTest(change=change):
                self.assertFalse(recovery_matches(report | change, *inputs))
        without_terminal = report | {'backend_terminal_result': 'unavailable'}
        without_terminal.pop('backend_exit_signal')
        self.assertTrue(recovery_matches(without_terminal, *inputs))
