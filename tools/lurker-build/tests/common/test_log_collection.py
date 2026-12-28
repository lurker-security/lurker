from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.common.console import operation
from lurker_build.common.log_collection import HostLogs, READ_LOGS
from lurker_build.common.transport.ssh import RemoteError


class Transport:
    def python(self, python, code, args, **kwargs):
        return subprocess.run([sys.executable, "-c", code, *args], capture_output=True, check=True, **kwargs)


class LogCollectionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.remote = self.root / "remote"
        self.remote.mkdir()

    def test_incremental_logs_resume_without_repeating_output_and_do_not_follow_links(self):
        log = self.remote / "worker.log"
        log.write_text("first unique line\n")
        secret = self.root / "outside"
        secret.write_text("do not read this")
        (self.remote / "link.log").symlink_to(secret)
        (self.remote / "progress.json").write_text(json.dumps({"detail": "Checks · 12 checked", "current": 12}))
        for index in range(2):
            with redirect_stdout(io.StringIO()), operation(self.root / "output", "Setup", ["debian"]) as output:
                collector = HostLogs(output, "debian", Transport(), sys.executable, self.remote)
                collector.sync(final=True)
                collector.sync(final=True)
                output.record("debian", {"status": "ready"})
                output.finish()
            with log.open("a") as stream:
                stream.write("second unique line\n" if index == 0 else "unused\n")
        text = (self.root / "output/hosts/debian/host.log").read_text()
        self.assertEqual(text.count("first unique line"), 1)
        self.assertEqual(text.count("second unique line"), 1)
        self.assertNotIn("do not read this", text)

    def test_mac_build_journal_is_visible_while_other_deep_directories_stay_private(self):
        work = self.remote / "work/b04"
        for folder in ("native-build-pipeline", "other", "source"):
            child = work / folder / "products"
            child.mkdir(parents=True)
            (child / "native.log").write_text("compiler output")
        response = Transport().python(sys.executable, READ_LOGS, [str(self.remote), "{}"], timeout=5)
        chunks = json.loads(response.stdout)["chunks"]
        self.assertEqual([chunk["path"] for chunk in chunks], ["work/b04/native-build-pipeline/products/native.log"])

    def test_final_collection_drains_large_logs_in_bounded_requests(self):
        data = "native compiler output\n" * 150000
        (self.remote / "worker.log").write_text(data)
        result = Transport().python(sys.executable, READ_LOGS, [str(self.remote), "{}"], timeout=5)
        first = json.loads(result.stdout)
        self.assertTrue(first["more"])
        self.assertLessEqual(first["chunks"][0]["offset"], 256 * 1024)
        with redirect_stdout(io.StringIO()), operation(self.root / "output", "Build", ["debian"]) as output:
            HostLogs(output, "debian", Transport(), sys.executable, self.remote).sync(final=True)
            output.record("debian", {"status": "PASS"})
            output.finish()
        text = (self.root / "output/hosts/debian/host.log").read_text()
        self.assertEqual(text.count("native compiler output"), 150000)

    def test_log_connection_failure_is_a_warning_and_preserves_the_product_result(self):
        with redirect_stdout(io.StringIO()), operation(self.root / "output", "Build", ["debian"]) as output:
            with patch.object(Transport, "python", side_effect=RemoteError("connection lost")):
                HostLogs(output, "debian", Transport(), sys.executable, self.remote).sync(final=True)
            output.record("debian", {"status": "PASS"})
            output.finish()
        summary = (self.root / "output/summary.log").read_text()
        self.assertIn("WARNING", summary)
        self.assertIn("Host logs are incomplete", summary)
        self.assertTrue(summary.rstrip().endswith("BUILD SUCCESS — 1 ready, 0 blocked, 0 failed"))


if __name__ == "__main__":
    unittest.main()
