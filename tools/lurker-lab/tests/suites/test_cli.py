from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.suites.cli import main


class ReportCommandTests(unittest.TestCase):
    def test_offline_command_selects_recorded_revision_and_returns_fixed_verdict(self):
        for verdict, expected_exit in (("PASS", 0), ("FAIL", 1), ("INCOMPLETE", 2)):
            with self.subTest(verdict=verdict), \
                 patch("lurker_lab.suites.cli.replay_snapshot", return_value={"verdict": verdict}) as replay, \
                 redirect_stdout(io.StringIO()) as output:
                result = main(["report", "--round", "pilot-20261207-example", "--output-root", "/private/lab",
                               "--revision", "2", "--host", "debian"])
                self.assertEqual(result, expected_exit)
                replay.assert_called_once_with(Path("/private/lab/pilot-20261207-example"), 2, "debian")
                self.assertIn(verdict, output.getvalue())

    def test_unsafe_round_or_invalid_evidence_returns_64_without_dispatch(self):
        with patch("lurker_lab.suites.cli.replay_snapshot") as replay, redirect_stderr(io.StringIO()):
            self.assertEqual(main(["report", "--round", "../other", "--output-root", "/private/lab"]), 64)
            replay.assert_not_called()
            replay.side_effect = ValueError("corrupt evidence")
            self.assertEqual(main(["report", "--round", "round-id", "--output-root", "/private/lab"]), 64)

    def test_parser_errors_use_the_invalid_invocation_exit(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["report"])
        self.assertEqual(error.exception.code, 64)


if __name__ == "__main__":
    unittest.main()
