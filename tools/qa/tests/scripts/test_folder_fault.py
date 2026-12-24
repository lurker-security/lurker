from unittest.mock import patch
from lurker_lab.common.scratch import scratch_root
import importlib.util
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "cases/test-folder-fault.py"
SPEC = importlib.util.spec_from_file_location("folder_fault", SCRIPT)
FAULT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FAULT)


class FullBackingTests(unittest.TestCase):
    def test_private_directory_alone_is_never_a_fill_target(self):
        with patch.object(FAULT, "TEST_ROOT", scratch_root()), \
                tempfile.TemporaryDirectory(dir=scratch_root(), prefix="lurker-folder-fault-") as root:
            backing = Path(root) / "backing"
            backing.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "separate, empty backing mount"):
                FAULT.fixture_backing(Path(root))
            self.assertEqual(list(backing.iterdir()), [])

    def test_successful_cli_exit_without_mount_cannot_write_baseline(self):
        import json

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cli = root / "bin/lurker"
            cli.parent.mkdir()
            cli.touch()
            manifest = {"selected_backends": ["cryfs"], "files": {"libexec/lurker/backends/cryfs": {"sha256": "a" * 64}}}
            with patch("sys.argv", ["test", str(cli), directory, "--commit", "b" * 40, "--runtime-tests"]), \
                    patch.object(FAULT.os, "geteuid", return_value=1000), patch.object(FAULT.os, "environ", {}), \
                    patch.object(FAULT.platform, "system", return_value="Linux"), patch.object(FAULT.platform, "node", return_value="test"), \
                    patch.object(FAULT, "fixture_backing", return_value=(root, root / "backing", 4096)), \
                    patch.object(FAULT.PACKAGE, "verified_package", return_value=manifest), \
                    patch.object(FAULT.CLI_TEST, "terminal"), patch.object(FAULT, "write_synced") as write, patch("builtins.print"):
                self.assertTrue(FAULT.main())
                write.assert_not_called()
            self.assertEqual(json.loads((root / "result.json").read_text())["failed_stage"], "commit-baseline")
