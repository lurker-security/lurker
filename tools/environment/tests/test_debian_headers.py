from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment import debian_headers


class DebianHeaders(unittest.TestCase):
    release = "6.12.122+deb13-amd64"
    version = "6.12.122-1"
    identity = SimpleNamespace(release=release, sudo="/usr/bin/sudo")
    missing = {"status": "blocked", "observed": {"release": None}}
    ready = {"status": "ready", "observed": {"release": release}}

    def test_matching_headers_only_and_release_rechecked(self):
        with TemporaryDirectory() as root, \
             patch.object(debian_headers, "headers", side_effect=[self.missing, self.ready]), \
             patch("lurker_lab.environment.packages.apt_installed", side_effect=[self.version, None, self.version]), \
             patch.object(debian_headers, "command", return_value=SimpleNamespace(stdout="  Candidate: 6.12.122-1\n")) as run:
            changes = debian_headers.prepare(self.identity, Path(root), apply=True)
        command = run.call_args.args[0]
        self.assertEqual(command[-1], "linux-headers-" + self.release + "=" + self.version)
        self.assertIn("--no-remove", command)
        self.assertIn("--no-upgrade", command)
        self.assertEqual(changes[0]["observed"], self.ready["observed"])

    def test_no_apt_for_verify_or_working_headers(self):
        with patch.object(debian_headers, "headers", return_value=self.ready), \
             patch.object(debian_headers, "package_adapter") as apt:
            for apply in (False, True):
                self.assertEqual(debian_headers.prepare(self.identity, None, apply=apply), [])
            apt.assert_not_called()

    def test_unavailable_or_different_revision_remains_blocked(self):
        for candidate in ("", "  Candidate: 6.12.122-2\n"):
            with self.subTest(candidate=candidate), patch.object(debian_headers, "headers", return_value=self.missing), \
                 patch("lurker_lab.environment.packages.apt_installed", side_effect=[self.version, None]), \
                 patch.object(debian_headers, "command", return_value=SimpleNamespace(stdout=candidate)) as run:
                self.assertEqual(debian_headers.prepare(self.identity, None, apply=True), [])
                run.assert_called_once_with(["/usr/bin/apt-cache", "policy", "linux-headers-" + self.release])
