from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment import fedora_headers


class FedoraHeaders(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.journal = Path(self.temporary.name)
        self.release = "7.2.11-300.fc45.x86_64"
        self.identity = SimpleNamespace(release=self.release, arch="x86_64", sudo="/usr/bin/sudo")
        self.missing = {"status": "blocked", "observed": {"release": None}}
        self.ready = {"status": "ready", "observed": {"release": self.release}}

    def test_exact_native_install_and_receipt(self):
        with patch.object(fedora_headers, "headers", side_effect=[self.missing, self.ready]), \
             patch.object(fedora_headers, "trusted_path"), \
             patch.object(fedora_headers, "command", side_effect=[
                 CompletedProcess([], 0, f"kernel-devel\t0\t{self.release}\n", ""),
                 CompletedProcess([], 0, "installed", ""),
             ]) as command:
            result = fedora_headers.prepare(self.identity, self.journal, apply=True)
        self.assertEqual(command.call_args_list[1].args[0][-3:], ["install", "-y", f"kernel-devel-0:{self.release}"])
        self.assertEqual(result[0]["observed"], self.ready["observed"])
        self.assertTrue((self.journal / "fedora-headers.json").is_file())

    def test_verify_or_existing_headers_never_use_dnf(self):
        for apply, observed in ((False, self.missing), (True, self.ready)):
            with self.subTest(apply=apply), patch.object(fedora_headers, "headers", return_value=observed), \
                 patch.object(fedora_headers, "command") as command:
                self.assertEqual(fedora_headers.prepare(self.identity, self.journal, apply=apply), [])
                command.assert_not_called()

    def test_unavailable_or_mismatched_candidate_never_installs(self):
        for output in ("", "kernel-devel\t0\t8.0.0-1.fc45.x86_64\n"):
            with self.subTest(output=output), patch.object(fedora_headers, "headers", return_value=self.missing), \
                 patch.object(fedora_headers, "trusted_path"), \
                 patch.object(fedora_headers, "command", return_value=CompletedProcess([], 0, output, "")) as command:
                if output:
                    with self.assertRaisesRegex(ValueError, "does not match"):
                        fedora_headers.prepare(self.identity, self.journal, apply=True)
                else:
                    self.assertEqual(fedora_headers.prepare(self.identity, self.journal, apply=True), [])
                command.assert_called_once()
