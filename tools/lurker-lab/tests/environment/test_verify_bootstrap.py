from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.inventory import load_site
from lurker_lab.common.records import read_json
from lurker_lab.environment.cli import run_host


class VerifyBootstrapTests(unittest.TestCase):
    def test_missing_git_or_python_does_not_install_or_start_a_worker(self):
        host = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml").hosts["debian"]
        for tools, missing in (({"python": "", "git": ""}, ["python", "git"]),
                               ({"python": "/usr/bin/python3", "git": ""}, ["git"])):
            with self.subTest(tools=tools), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                identity = SimpleNamespace(home="/home/tester")
                lock = Mock()
                manifest = {"action": "verify", "operation": "20261207T003914Z-46870c06", "tokens": {host.id: "a" * 32}}
                with patch("lurker_lab.environment.cli.SSH"), \
                     patch("lurker_lab.environment.cli.HostLock", return_value=lock), \
                     patch("lurker_lab.environment.cli.resolve", return_value=tools), \
                     patch("lurker_lab.environment.cli.bootstrap") as install, \
                     patch("lurker_lab.environment.cli.transfer_file") as transfer, \
                     patch("lurker_lab.environment.cli.remote_job") as worker:
                    record = run_host(None, host, identity, {}, root, manifest)
                self.assertEqual(record["status"], "blocked")
                self.assertEqual(record["missing_bootstrap"], missing)
                self.assertFalse(record["lock_retained"])
                self.assertEqual(read_json(root / "hosts/debian/result.json"), record)
                lock.release.assert_called_once()
                install.assert_not_called()
                transfer.assert_not_called()
                worker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
