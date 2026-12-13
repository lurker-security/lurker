from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.report_scope import report_labels
from lurker_lab.suites.report_supplements import read_supplements
from lurker_lab.suites.signature_campaign import run_signatures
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
        identity = patch("lurker_lab.suites.signature_campaign.tools_identity", return_value=tool_identity())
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
