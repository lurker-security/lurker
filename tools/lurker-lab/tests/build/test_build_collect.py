import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.build.collect import fetch
from lurker_lab.common.ssh import RemoteError


class CollectionControls(unittest.TestCase):
    def test_no_partial_or_corrupt_package_is_published(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "debian/lurker.deb"
            assignment = {"bytes": 5, "sha256": hashlib.sha256(b"bytes").hexdigest()}
            host = SimpleNamespace(ssh="test")
            def transfer(argv, *, stdout, **kwargs):
                data, code = next(responses)
                stdout.write(data)
                return SimpleNamespace(returncode=code)
            responses = iter([(b"by", 255), (b"other", 0), (b"bytes", 0)])
            with patch("lurker_lab.build.collect.subprocess.run", transfer):
                for error in (RemoteError, ValueError):
                    with self.assertRaises(error):
                        fetch(host, "/remote", target, assignment, 10)
                    self.assertFalse(target.exists())
                fetch(host, "/remote", target, assignment, 10)
                fetch(host, "/remote", target, assignment, 10)
                self.assertEqual(target.read_bytes(), b"bytes")
