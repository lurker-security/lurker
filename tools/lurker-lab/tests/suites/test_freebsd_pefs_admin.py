"""Exercise the fixed PEFS staging and receipt boundaries."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.freebsd_pefs_admin import administrator_pefs_source, project_pefs_facts, read_pefs_request


class FreeBSDPEFSAdministratorTests(unittest.TestCase):
    def test_administrator_program_rejects_unassigned_requests_before_mutation(self):
        program = administrator_pefs_source()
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
        with patch("lurker_lab.suites.freebsd_pefs_admin.guard_owner", return_value=request["owner"]) as guard:
            self.assertEqual(read_pefs_request(request), request["owner"])
            for changed in ({"credential": "both"}, {"extra": "argument"}, {"transaction": "../outside"}):
                with self.assertRaises(ValueError):
                    read_pefs_request(request | changed)
            guard.assert_called_once_with(request["owner"])

    def test_receipt_projection_omits_keyfile_and_raw_process_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / "keyfile.json"
            path.write_text(json.dumps({"keyfile": "private", "keyfile_sha256": "private",
                                        "credential": "keyfile", "verify_sha256": {"page.txt": "fixed"},
                                        "cases": [{"action": "mount", "exit_code": 0, "timed_out": False,
                                                   "prompts": 0, "log": "private"}]}))
            with patch("lurker_lab.suites.freebsd_pefs_admin.root_path", return_value=path):
                self.assertEqual(project_pefs_facts(directory, "keyfile"), {
                    "credential": "keyfile", "verify_sha256": {"page.txt": "fixed"},
                    "commands": [{"action": "mount", "exit_code": 0, "timed_out": False, "prompts": 0}],
                })
