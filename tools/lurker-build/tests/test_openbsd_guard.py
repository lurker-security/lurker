from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

from lurker_build.common.openbsd_guard import administrator_python


class OpenBSDPackageInterpreterTests(unittest.TestCase):
    def test_resolves_and_rechecks_the_protected_native_interpreter(self):
        with tempfile.TemporaryDirectory() as root, patch("lurker_build.common.openbsd_guard.root_path") as check:
            directory = Path(root).resolve()
            alias = directory / "python3"
            installed = directory / "python3.15"
            installed.touch()
            installed.chmod(0o755)
            alias.symlink_to(installed)
            check.side_effect = [directory, installed]
            self.assertEqual(administrator_python(), str(installed))
            self.assertEqual(check.call_args_list, [call("/usr/local/bin", directory=True), call(installed, single=True)])
            installed.chmod(0o600)
            check.side_effect = [directory, installed]
            with self.assertRaises(ValueError):
                administrator_python()
            alias.unlink()
            alias.symlink_to("/bin/sh")
            check.side_effect = [directory]
            with self.assertRaises(ValueError):
                administrator_python()
