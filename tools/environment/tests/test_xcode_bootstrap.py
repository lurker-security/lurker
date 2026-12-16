from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import read_json
from lurker_lab.common.transport.ssh import RemoteCommandError
from lurker_lab.environment.xcode_bootstrap import prepare


MAC = SimpleNamespace(system="Darwin", arch="arm64", machine="mac", boot="boot", uid=501)
ABSENT = {"developer": "", "sdk": "", "compiler": "", "ready": "no"}
READY = {"developer": "/Library/Developer/CommandLineTools", "sdk": "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
         "compiler": "/Library/Developer/CommandLineTools/usr/bin/clang", "ready": "yes"}


class XcodeBootstrapTests(unittest.TestCase):
    def test_existing_tools_do_not_request_or_change_installation(self):
        transport = Mock()
        with patch("lurker_lab.environment.xcode_bootstrap.inspect", return_value=READY):
            self.assertEqual(prepare(transport, MAC, None), [])
        transport.run.assert_not_called()

    def test_console_request_is_persisted_once_and_resumes_after_approval(self):
        with tempfile.TemporaryDirectory() as temporary:
            journal = Path(temporary) / "xcode.json"
            transport = Mock()

            def request(argv, check):
                self.assertEqual(read_json(journal)["status"], "console-required")
                self.assertEqual(argv, ["/usr/bin/xcode-select", "--install"])
                self.assertFalse(check)
                return subprocess.CompletedProcess(argv, 0, b"install requested", b"")

            transport.run.side_effect = request
            with patch("lurker_lab.environment.xcode_bootstrap.inspect", return_value=ABSENT):
                for _ in range(2):
                    with self.assertRaisesRegex(RemoteCommandError, "Mac console"):
                        prepare(transport, MAC, journal)
            transport.run.assert_called_once()
            with patch("lurker_lab.environment.xcode_bootstrap.inspect", return_value=READY):
                changes = prepare(transport, MAC, journal)
            self.assertEqual(changes[0]["before"], ABSENT)
            self.assertEqual(read_json(journal)["status"], "ready")

    def test_selected_incomplete_xcode_requires_its_console_action(self):
        with tempfile.TemporaryDirectory() as temporary:
            transport = Mock()
            with patch("lurker_lab.environment.xcode_bootstrap.inspect", return_value=ABSENT | {"developer": "/Applications/Xcode.app"}):
                with self.assertRaisesRegex(RemoteCommandError, "license or component"):
                    prepare(transport, MAC, Path(temporary) / "xcode.json")
            transport.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
