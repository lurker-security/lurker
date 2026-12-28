import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_build.engine.collect import collect, fetch
from lurker_build.common.transport.ssh import RemoteError


class CollectionControls(unittest.TestCase):
    def test_all_logs_share_one_transfer_and_recovery_keeps_verified_files(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        host = SimpleNamespace(id="freebsd", ssh="test")
        data = [b"", b"hello", b"world"]
        logs = [dict(path=f"logs/b05-{i}.txt", bytes=len(value), sha256=hashlib.sha256(value).hexdigest())
                for i, value in enumerate(data)]
        result = dict(host=host.id, operation="op", stages=[dict(logs=logs)], status="FAIL")

        def transfer(argv, *, stdout, **kwargs):
            stdout.write(b"".join(data))
            return SimpleNamespace(returncode=0)

        with patch("lurker_build.engine.collect.subprocess.run", side_effect=transfer) as run:
            for _ in range(2):
                collect(root, {"operation": "op"}, host, Path("/remote"), result, lambda: 10)
            run.assert_called_once()
            for log, value in zip(logs, data):
                self.assertEqual((root / "hosts" / host.id / log["path"]).read_bytes(), value)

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
            with patch("lurker_build.engine.collect.subprocess.run", transfer):
                for error in (RemoteError, ValueError):
                    with self.assertRaises(error):
                        fetch(host, "/remote", target, assignment, 10)
                    self.assertFalse(target.exists())
                fetch(host, "/remote", target, assignment, 10)
                fetch(host, "/remote", target, assignment, 10)
                self.assertEqual(target.read_bytes(), b"bytes")
