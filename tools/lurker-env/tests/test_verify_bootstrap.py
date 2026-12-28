import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from lurker_env.common.inventory import load_site
from lurker_env.common.records import read_json
from lurker_env.common.transport.ssh import RemoteCommandError
from lurker_env.environment.cli import run_host


class VerifyBootstrapTests(unittest.TestCase):
    def test_contended_lock_is_retained_only_when_ownership_is_ours_or_unclear(self):
        host = load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml").hosts["debian"]
        identity = SimpleNamespace(home="/home/tester")
        token = "a" * 32
        manifest = {"action": "apply", "operation": "20261207T003914Z-46870c06", "tokens": {host.id: token}}
        for owner, retained in (({"token": "b" * 32}, False), (None, False),
                                ({"token": token}, True), ({"token": "invalid"}, True), ({}, True)):
            with self.subTest(owner=owner), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                lock = Mock()
                lock.acquire.side_effect = RemoteCommandError("machine lock belongs to another operation", 73)
                lock.inspect.return_value = owner
                with (patch("lurker_env.environment.cli.SSH"),
                      patch("lurker_env.environment.cli.HostLock", return_value=lock),
                      patch("lurker_env.environment.cli.ansible.install") as install):
                    record = run_host(None, host, identity, {}, root, manifest)
                self.assertEqual((record["status"], record["lock_retained"]), ("blocked", retained))
                self.assertEqual(read_json(root / "hosts/debian/result.json"), record)
                lock.inspect.assert_called_once()
                lock.release.assert_not_called()
                install.assert_not_called()

    def test_missing_git_or_python_does_not_install_or_start_a_worker(self):
        host = load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml").hosts["debian"]
        for tools, missing in (({"python": "", "git": ""}, ["python", "git"]),
                               ({"python": "/usr/bin/python3", "git": ""}, ["git"])):
            with self.subTest(tools=tools), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                identity = SimpleNamespace(home="/home/tester")
                lock = Mock()
                manifest = {"action": "verify", "operation": "20261207T003914Z-46870c06", "tokens": {host.id: "a" * 32}}
                with patch("lurker_env.environment.cli.SSH"), \
                     patch("lurker_env.environment.cli.HostLock", return_value=lock), \
                     patch("lurker_env.environment.cli.resolve", return_value=tools), \
                     patch("lurker_env.environment.cli.ansible.install") as install, \
                     patch("lurker_env.environment.cli.transfer_file") as transfer, \
                     patch("lurker_env.environment.cli.remote_job") as worker:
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
