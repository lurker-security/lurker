from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment import gentoo_wtype


class GentooWtypeTests(unittest.TestCase):
    def setUp(self):
        self.which = self.enterContext(patch.object(gentoo_wtype.shutil, "which"))
        self.trusted = self.enterContext(patch.object(gentoo_wtype, "trusted_path"))
        self.run = self.enterContext(patch.object(gentoo_wtype.subprocess, "run"))
        self.run.return_value = SimpleNamespace(returncode=1, stderr="Usage: wtype <text-to-type>")
        self.enterContext(patch.object(gentoo_wtype, "sha256_file", return_value="a" * 64))

    def probe(self):
        return gentoo_wtype.probe({"PATH": "/usr/local/bin:/usr/bin"})

    def test_missing_and_working_tool(self):
        self.which.side_effect = [None, "/usr/local/bin/wtype"]
        self.assertEqual(self.probe()["status"], "blocked")
        self.assertEqual(self.probe()["status"], "ready")

    def test_preserve_broken_or_user_writable_tool_without_replacing_it(self):
        self.which.return_value = "/usr/bin/wtype"
        self.trusted.side_effect = ValueError("unsafe")
        self.assertEqual(self.probe()["status"], "blocked")
        self.run.assert_not_called()
        self.trusted.side_effect = None
        self.run.return_value = SimpleNamespace(returncode=127, stderr="missing library")
        self.assertEqual(self.probe()["status"], "blocked")
