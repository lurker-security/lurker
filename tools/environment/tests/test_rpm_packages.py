from subprocess import CompletedProcess
from unittest.mock import patch
import unittest

from lurker_lab.environment.rpm_packages import installed


class RPMTests(unittest.TestCase):
    def test_missing_and_ambiguous_native_versions(self):
        with patch("lurker_lab.environment.rpm_packages.query", return_value=CompletedProcess([], 1, "", "")):
            self.assertIsNone(installed("package"))
        with patch("lurker_lab.environment.rpm_packages.query", return_value=CompletedProcess([], 0, "1.0\n2.0\n", "")):
            with self.assertRaisesRegex(ValueError, "multiple installed"):
                installed("package")
