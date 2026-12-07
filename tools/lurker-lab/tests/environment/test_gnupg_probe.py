from pathlib import Path
import os
import shutil
import socket
from subprocess import CompletedProcess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.common.records import read_json
from lurker_lab.environment.gnupg_probe import close_agent, probe, socket_absent


class GnuPGProbeTests(unittest.TestCase):
    def test_long_socket_paths_do_not_hide_a_live_private_peer(self):
        previous = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory) / ("long-" * 24)
            parent.mkdir()
            path = parent / "S.gpg-agent"
            self.assertTrue(socket_absent(path))
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                os.chdir(parent)
                try:
                    server.bind(path.name)
                    server.listen(1)
                finally:
                    os.chdir(previous)
                self.assertFalse(socket_absent(path))
            self.assertTrue(socket_absent(path))
            self.assertEqual(os.getcwd(), previous)

    def test_completion_requires_the_original_agent_and_socket_to_be_absent(self):
        trace = MagicMock()
        trace.run.side_effect = [CompletedProcess([], 0, b"D 12345\nOK\n", b""),
                                 CompletedProcess([], 0, b"/private/keyring/S.gpg-agent\n", b"")]
        trace.succeeds.return_value = True
        connection = MagicMock()
        connection.__enter__.return_value.connect.side_effect = ConnectionRefusedError
        with patch("lurker_lab.environment.gnupg_probe.process_identity", side_effect=["original", ""]), \
             patch("os.open", side_effect=[10, 11]), patch("os.fchdir"), patch("os.close"), \
             patch("socket.socket", return_value=connection):
            self.assertTrue(close_agent("/native/gpgconf", "/private/keyring", trace))
        self.assertIn("--no-autostart", trace.run.call_args_list[0].args[1])
        self.assertEqual(trace.agent_identity["process"], {"pid": 12345, "signature": "original"})

    def test_uncertain_completion_preserves_the_keyring_for_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trace = MagicMock()
            trace.succeeds.return_value = False
            trace.run.return_value = CompletedProcess([], 0, b"--other-option\n", b"")
            trace.records = []
            trace.agent_identity = None
            with patch("lurker_lab.environment.gnupg_probe.resolve_tool", return_value="/native/gpg"), \
                 patch("pathlib.Path.is_file", return_value=True), \
                 patch("lurker_lab.environment.gnupg_probe.ProbeCommands", return_value=trace), \
                 patch("lurker_lab.environment.gnupg_probe.close_agent", return_value=False):
                with self.assertRaisesRegex(RuntimeError, "retain"):
                    probe(SimpleNamespace(), {}, root)
            record = read_json(root / "gnupg-probe.json")
            self.assertFalse(record["observed"]["cleanup"])
            home = Path(record["observed"]["retained_keyring"])
            self.assertTrue(home.is_dir())
            self.assertLess(len(os.fsencode(home / "S.gpg-agent")), 100)
            self.assertEqual(record["fixture"]["inode"], home.parent.stat().st_ino)
            shutil.rmtree(home.parent)


if __name__ == "__main__":
    unittest.main()
