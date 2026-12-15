"""Exercise the fixed PEFS staging and receipt boundaries."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.freebsd.freebsd_backing_admin import administrator_backing_source, backing_result
from lurker_lab.suites.freebsd.freebsd_backing_admin import project_backing_facts, read_backing_request


class FreeBSDPEFSAdministratorTests(unittest.TestCase):
    def test_administrator_program_rejects_unassigned_requests_before_mutation(self):
        program = administrator_backing_source("pefs")
        compile(program, "<freebsd-pefs-administrator>", "exec")
        self.assertNotIn("from lurker_lab", program)
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", program], cwd=temporary,
                                    input=b"{}", capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"original assigned case", result.stderr)
            self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_request_refuses_extra_arguments_and_changed_credential(self):
        request = {"owner": {"uid": 1001}, "transaction": "a" * 32, "credential": "password", "action": "run",
                   "product_commit": "b" * 40, "tools": "/private/tools.zip", "tools_sha256": "c" * 64,
                   "cli_sha256": "d" * 64, "pdf": "/private/bitcoin.pdf"}
        with patch("lurker_lab.suites.freebsd.freebsd_backing_admin.guard_owner", return_value=request["owner"]) as guard:
            self.assertEqual(read_backing_request(request, "pefs"), request["owner"])
            for changed in ({"credential": "both"}, {"extra": "argument"}, {"transaction": "../outside"}):
                with self.assertRaises(ValueError):
                    read_backing_request(request | changed, "pefs")
            guard.assert_called_once_with(request["owner"])

    def test_receipt_projection_omits_keyfile_and_raw_process_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / "keyfile.json"
            path.write_text(json.dumps({"keyfile": "private", "keyfile_sha256": "private",
                                        "credential": "keyfile", "verify_sha256": {"page.txt": "fixed"},
                                        "cases": [{"action": "mount", "exit_code": 0, "timed_out": False,
                                                   "prompts": 0, "log": "private"}]}))
            with patch("lurker_lab.suites.freebsd.freebsd_backing_admin.root_path", return_value=path):
                self.assertEqual(project_backing_facts(path), {
                    "credential": "keyfile", "verify_sha256": {"page.txt": "fixed"},
                    "commands": [{"action": "mount", "exit_code": 0, "timed_out": False, "prompts": 0}],
                })

    def test_cryfs_administrator_requires_the_original_selected_backing(self):
        compile(administrator_backing_source("cryfs"), "<freebsd-cryfs-administrator>", "exec")
        receipt = {"status": "passed", "patches": {}, "cryfs_revision": "a" * 40,
                   "runs": [{"backing": "ntfs", "native_type": "ntfs", "resources_restored": True}]}
        path = Path("/case/scratch/cryfs-backing-12345678")
        with (patch("lurker_lab.suites.freebsd.freebsd_backing_admin.backing_receipt", return_value=(path, receipt)),
              patch("lurker_lab.suites.freebsd.freebsd_backing_admin.project_backing_facts", return_value={}) as facts):
            observed = backing_result(path.parent, "cryfs-backing-", "cryfs", "ntfs")
            self.assertTrue(observed["resources_restored"])
            self.assertEqual(observed["backing_format"], "ntfs")
            facts.assert_called_once_with(path / "ntfs" / "cryfs.json")
            with self.assertRaisesRegex(ValueError, "different backing"):
                backing_result(path.parent, "cryfs-backing-", "cryfs", "exfat")
