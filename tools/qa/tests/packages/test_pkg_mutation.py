import ast
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_lab.suites.packages.pkg_mutation import ROOT_MUTATE, pkg_boot_matches


class NativePkgMutationProgramTests(unittest.TestCase):
    def test_new_boot_requires_the_same_kernel_and_confirmed_original_lock(self):
        with TemporaryDirectory() as tmp:
            active = Path(tmp)
            native = SimpleNamespace(sysname="FreeBSD", release="15.1-RELEASE")
            owner = {"boot": "boot-1", "token": "original"}
            self.assertTrue(pkg_boot_matches(active, Path, owner, "boot-1", "install", native))
            self.assertFalse(pkg_boot_matches(active, Path, owner, "boot-2", "restore", native))
            handoff = active / "reboot-handoff"
            handoff.mkdir()
            (handoff / "owner.json").write_text(json.dumps(owner))
            (handoff / "release").write_text(native.release)
            self.assertFalse(pkg_boot_matches(active, Path, owner, "boot-2", "restore", native))
            (handoff / "boot").write_text("boot-2")
            self.assertTrue(pkg_boot_matches(active, Path, owner, "boot-2", "restore", native))
            self.assertFalse(pkg_boot_matches(active, Path, owner, "boot-2", "install", native))
            self.assertFalse(pkg_boot_matches(active, Path, owner | {"token": "other"}, "boot-2", "restore", native))
            self.assertFalse(pkg_boot_matches(active, Path, owner, "boot-3", "restore", native))
            self.assertFalse(pkg_boot_matches(active, Path, owner, "boot-2", "restore",
                                              SimpleNamespace(sysname="FreeBSD", release="other")))
            dragonfly = SimpleNamespace(sysname="DragonFly", release=native.release)
            for action in ("probe", "restore"):
                self.assertTrue(pkg_boot_matches(active, Path, owner, "boot-2", action, dragonfly))
                self.assertFalse(pkg_boot_matches(active, Path, owner, "boot-3", action, dragonfly))
            for action in ("install", "reinstall", "remove"):
                self.assertFalse(pkg_boot_matches(active, Path, owner, "boot-2", action, dragonfly))

    def test_program_has_no_user_import_or_process_termination_operation(self):
        tree = ast.parse(ROOT_MUTATE)
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports.update(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        self.assertFalse(any(name and name.startswith("lurker") for name in imports))
        methods = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertFalse(methods & {"kill", "terminate", "killpg"})
        commands = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        self.assertIn("add", commands)
        self.assertIn("delete", commands)
        self.assertNotIn("upgrade", commands)

    def test_unknown_action_is_rejected_before_access_to_a_root_journal(self):
        packet = b'{"schema":1,"action":"erase","transaction":"fixture","lock":{}}'
        stdin = type("Input", (), {"buffer": io.BytesIO(packet)})()
        with patch("os.geteuid", return_value=0), patch("sys.stdin", stdin), patch("sys.stdout", new_callable=io.StringIO) as output:
            with self.assertRaises(SystemExit) as result:
                exec(compile(ROOT_MUTATE, "fixed-pkg-mutation", "exec"), {})
        self.assertEqual(result.exception.code, 1)
        self.assertIn("unknown native PKG action", output.getvalue())
