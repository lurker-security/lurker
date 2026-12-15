import os
from pathlib import Path
import secrets
import sys
import tempfile
import unittest

from lurker_lab.common.checks.probe_commands import ProbeCommands


class ProbeCommandTests(unittest.TestCase):
    def test_private_pipe_and_native_outputs_do_not_enter_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            secret = secrets.token_bytes(32).hex().encode()
            trace = ProbeCommands(directory, dict(os.environ))
            result = trace.run("private-pipe", [sys.executable, "-c",
                              "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"], private_input=secret)
            self.assertEqual(result.stdout, secret)
            self.assertNotIn(secret.decode(), repr(trace.records))
            self.assertEqual(trace.records[0]["stdout"]["bytes"], len(secret))
            self.assertEqual(len(trace.records[0]["stdout"]["sha256"]), 64)
            trace.run("fixture-path", [str(Path(directory) / "missing")])
            self.assertEqual(trace.records[1]["argv"], ["<fixture>/missing"])
            self.assertEqual(trace.records[1]["reason"], "unavailable")


if __name__ == "__main__":
    unittest.main()
