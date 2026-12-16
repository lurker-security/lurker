from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment import gentoo_wtype


class GentooWtypeTests(unittest.TestCase):
    def setUp(self):
        self.which = self.enterContext(patch.object(gentoo_wtype.shutil, "which"))
        self.build = self.enterContext(patch.object(gentoo_wtype, "build"))
        self.trusted = self.enterContext(patch.object(gentoo_wtype, "trusted_path"))
        self.run = self.enterContext(patch.object(gentoo_wtype.subprocess, "run"))
        self.run.return_value = SimpleNamespace(returncode=1, stderr="Usage: wtype <text-to-type>")
        self.enterContext(patch.object(gentoo_wtype, "sha256_file", return_value="a" * 64))

    def prepare(self, apply):
        return gentoo_wtype.prepare(None, {}, {"PATH": "/usr/local/bin:/usr/bin"}, None, None, apply=apply)

    def test_missing_tool_is_only_installed_on_apply(self):
        self.which.side_effect = [None, None, "/usr/local/bin/wtype", "/usr/local/bin/wtype"]
        self.build.return_value = {"observed": {"changed": True}}
        self.assertEqual(self.prepare(False)[1]["status"], "blocked")
        self.build.assert_not_called()
        changes, first = self.prepare(True)
        self.assertEqual(changes, [self.build.return_value])
        self.assertEqual(first["status"], "ready")
        self.assertEqual(self.prepare(True), ([], first))
        self.build.assert_called_once()

    def test_preserve_broken_or_user_writable_tool_without_replacing_it(self):
        self.which.return_value = "/usr/bin/wtype"
        self.trusted.side_effect = ValueError("unsafe")
        self.assertEqual(self.prepare(True)[1]["status"], "blocked")
        self.run.assert_not_called()
        self.trusted.side_effect = None
        self.run.return_value = SimpleNamespace(returncode=127, stderr="missing library")
        self.assertEqual(self.prepare(True)[1]["status"], "blocked")
        self.build.assert_not_called()
