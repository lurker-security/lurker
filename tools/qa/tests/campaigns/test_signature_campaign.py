from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.reports.report_scope import report_labels
from lurker_lab.suites.reports.report_supplements import read_supplements
from lurker_lab.suites.campaigns.signature_campaign import run_signatures
from test_planner import tool_identity


class SignatureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.packages = self.root / "packages"
        self.hosts = ["freebsd", "debian"]
        for name in ("freebsd/first.pkg", "debian/second.deb"):
            path = self.packages / name
            path.parent.mkdir(parents=True)
            path.write_bytes(name.encode())
        identity = patch("lurker_lab.suites.campaigns.signature_campaign.tools_identity", return_value=tool_identity())
        identity.start()
        self.addCleanup(identity.stop)

    @unittest.skipUnless(all(shutil.which(name) for name in ("gpg", "gpgv", "gpgconf")), "requires GnuPG")
    def test_verify_and_replay_without_packages_or_gpg(self):
        outcome = run_signatures(self.root, self.packages, self.hosts)
        self.assertEqual(outcome["status"], "PASS", outcome)
        self.assertEqual(len(outcome["steps"]), 7)
        shutil.rmtree(self.packages)
        with patch("subprocess.Popen", side_effect=AssertionError("offline only")):
            report, = read_supplements([self.root], report_labels())["signatures"]
            self.assertEqual(report["details"], outcome["steps"])
            path, = self.root.glob("signature-evidence/*/checks/altered-inventory.stderr")
            path.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "evidence changed"):
                read_supplements([self.root], report_labels())

    def test_missing_gpg_blocks_before_signing(self):
        with patch("shutil.which", return_value=None):
            result = run_signatures(self.root, self.packages, self.hosts)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("gpgv", result["report_note"])
        with self.assertRaises(ValueError):
            run_signatures(self.root, self.packages, ["freebsd", "freebsd"])

    def test_command_publishes_blocked_report_without_ssh(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from lurker_lab.suites.cli import main

        config = self.root / "site.toml"
        config.write_bytes((Path(__file__).resolve().parents[3] / "common/tests/fixtures/local-site.toml").read_bytes())
        args = ["signatures", "--config", str(config), "--packages", str(self.packages),
                "--host", "freebsd", "--host", "debian"]
        with (patch("shutil.which", return_value=None), redirect_stdout(StringIO()),
              patch("subprocess.Popen", side_effect=AssertionError("unexpected subprocess"))):
            self.assertEqual(main(args), 2)
        page = (self.root / "results/test/full-report/index.html").read_text()
        self.assertIn("Missing commands: gpg, gpgv, gpgconf", page)
