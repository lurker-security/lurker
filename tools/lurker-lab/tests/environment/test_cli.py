import contextlib
import io
from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.environment.cli import main


class CLITests(unittest.TestCase):
    def test_invalid_site_and_host_stop_before_ssh(self):
        example = Path(__file__).resolve().parents[2] / "examples/site.toml"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "site.toml"
            path.write_text(example.read_text().replace("build_jobs = 2", "unknown = true\nbuild_jobs = 2"))
            with patch("lurker_lab.environment.cli.inspect_hosts") as inspect, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["inspect", "--config", str(path)]), 64)
                inspect.assert_not_called()
            with patch("lurker_lab.environment.cli.inspect_hosts") as inspect, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["inspect", "--config", str(example), "--host", "missing"]), 64)
                inspect.assert_not_called()

    def test_invalid_command_returns_usage_exit(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["inspect"])
        self.assertEqual(error.exception.code, 64)

    def test_recovery_requires_an_explicit_host(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["recover", "--config", "/tmp/site.toml", "--operation", "setup-id"])
        self.assertEqual(error.exception.code, 64)


if __name__ == "__main__":
    unittest.main()
