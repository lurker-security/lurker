import os
import subprocess
import sys
import unittest

from lurker_lab.suites.deb_transaction import ROOT_PREPARE


class NativeTransactionBoundaryTests(unittest.TestCase):
    @unittest.skipIf(os.getuid() == 0, "the tool test must run as the login user")
    def test_fixed_root_program_refuses_login_user_before_reading_host_state(self):
        result = subprocess.run([sys.executable, "-I", "-S", "-c", ROOT_PREPARE], input=b"{}", capture_output=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"requires the administrator", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_root_program_has_no_dependency_on_the_tool_or_candidate_checkout(self):
        compile(ROOT_PREPARE, "fixed-root-package-prepare", "exec")
        self.assertNotIn("lurker_lab", ROOT_PREPARE)
        self.assertNotIn("sys.path", ROOT_PREPARE)
