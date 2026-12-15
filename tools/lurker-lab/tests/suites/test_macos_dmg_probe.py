import json
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos import macos_dmg_probe as dmg


class MacPackagingProbeTests(unittest.TestCase):
    def test_plain_python_site_needs_no_installation_history(self):
        with TemporaryDirectory() as root, patch.object(sys, "path", [root, *sys.path]), patch.object(dmg.subprocess, "run") as run:
            for name in ("ds_store", "mac_alias"):
                folder = Path(root) / name
                folder.mkdir()
                (folder / "__init__.py").write_text("# native probe fixture")
            run.return_value.stdout = json.dumps({"ds-store": "1.3.3", "mac-alias": "2.2.2"})
            record = dmg.packaging_runtime(sys.executable, {}, root)
            self.assertEqual(record["site"], root)
            (Path(root) / "unrelated").touch()
            self.assertEqual(record["files"], dmg.inventory(root))
            (folder / "__init__.py").write_text("# changed")
            self.assertNotEqual(record["files"], dmg.inventory(root))
            run.return_value.stdout = json.dumps({"ds-store": "1.3.3", "mac-alias": "other"})
            self.assertIsNone(dmg.packaging_runtime(sys.executable, {}, root))
