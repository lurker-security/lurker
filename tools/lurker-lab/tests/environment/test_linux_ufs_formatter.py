from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment.linux_ufs_formatter import BINARY, ROLE, find_formatter, prepare_formatter


class LinuxUfsFormatterTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(TemporaryDirectory())
        self.workspace = Path(temporary)
        self.system = SimpleNamespace(system="Linux")
        module = "lurker_lab.environment.linux_ufs_formatter."
        self.find = self.enterContext(patch(module + "find_formatter"))
        self.build = self.enterContext(patch(module + "build_formatter"))
        self.install = self.enterContext(patch(module + "install"))
        self.installation = self.enterContext(patch(module + "observe_installation", return_value=None))
        self.probe = self.enterContext(patch(module + "probe_formatter"))

    def prepare(self, apply):
        return prepare_formatter({}, self.system, {}, {}, {}, self.workspace, apply=apply)

    def test_verify_does_not_install_a_missing_formatter(self):
        self.find.return_value = None
        changes, capability = self.prepare(False)
        self.assertEqual(changes, [])
        self.assertEqual(capability["status"], "blocked")
        self.build.assert_not_called()
        self.install.assert_not_called()

    def test_apply_preserves_a_protected_administrator_supplied_formatter(self):
        path = Path("/usr/bin/makefs-freebsd")
        self.find.return_value = path
        self.probe.return_value = {"path":str(path),"sha256":"a"*64,"formats":["ufs1","ufs2"]}
        changes, capability = self.prepare(True)
        self.assertEqual(changes, [])
        self.assertEqual(capability["status"], "ready")
        self.assertIs(capability["observed"]["administrator_supplied"], True)
        self.assertEqual(capability["observed"]["formats"], ["ufs1","ufs2"])
        self.build.assert_not_called()
        self.install.assert_not_called()

    def test_first_apply_installs_staged_binary_and_repeat_only_observes(self):
        path = Path("/usr/local/bin/makefs-freebsd")
        self.find.side_effect = [None, path, path, path, path]
        self.probe.return_value = {"path":str(path),"sha256":"a"*64,"formats":["ufs1","ufs2"]}
        self.installation.return_value = {"sha256":"a"*64,"path":str(path)}
        self.build.return_value = self.workspace / "stage"
        self.install.return_value = {"observed":{"changed":True}}
        changes, capability = self.prepare(True)
        self.assertEqual(changes, [{"observed":{"changed":True}}])
        self.install.assert_called_once_with(ROLE,BINARY,self.build.return_value,{},self.system,self.workspace)
        self.assertEqual(capability["observed"]["installation"], self.installation.return_value)
        repeated, second_capability = self.prepare(True)
        self.assertEqual(repeated, [])
        self.assertEqual(second_capability, capability)
        self.build.assert_called_once()
        self.install.assert_called_once()

    def test_protected_path_failure_never_triggers_replacement(self):
        self.find.side_effect = ValueError("unsafe formatter")
        changes, capability = self.prepare(True)
        self.assertEqual(changes, [])
        self.assertEqual(capability["status"], "blocked")
        self.assertEqual(capability["observed"]["problem"], "unsafe formatter")
        self.install.assert_not_called()


class FormatterSelectionTests(unittest.TestCase):
    def test_selection_uses_first_system_path_in_installed_cli_order(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / "bin",root / "local"]
            for path in paths:
                path.mkdir()
                binary = path / BINARY
                binary.touch()
                binary.chmod(0o755)
            module = "lurker_lab.environment.linux_ufs_formatter."
            with patch("lurker_lab.common.checks.filesystem_probes.SYSTEM_PATHS", paths), \
                 patch("lurker_lab.common.checks.filesystem_probes.trusted_path") as trusted:
                self.assertEqual(find_formatter(),paths[0]/BINARY)
                trusted.assert_called_once_with(paths[0]/BINARY)
