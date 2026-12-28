from pathlib import Path
import tempfile
import unittest

from lurker_build.engine.report import publish, render
from lurker_build.common.inventory import HOST_IDS
from lurker_build.common.records import read_json, sha256_file


class BuildReportTests(unittest.TestCase):
    def test_replay_links_and_failure_precedence(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        operation = root / "build"
        plan = dict(schema=1, operation="build", version="1.2.3", product={}, tools={}, lockfile_sha256="abc",
                    output=str(root / "packages"), hosts={key: "private-alias" for key in HOST_IDS})
        records = {key: dict(status="BLOCKED", stages=[], problem="<offline>") for key in HOST_IDS}
        log = operation / "hosts/debian/logs/b04-build.txt"
        log.parent.mkdir(parents=True)
        log.write_bytes(b"failure")
        records["debian"] = dict(status="FAIL", stages=[dict(stage="B04", status="FAIL", logs=[
            dict(path="logs/b04-build.txt", bytes=7, sha256=sha256_file(log))])])
        self.assertEqual(publish(operation, plan, records), 1)
        html = (operation / "report.html").read_bytes()
        self.assertEqual(html, render(read_json(operation / "results.json")))
        self.assertIn(b'href="hosts/debian/logs/b04-build.txt"', html)
        self.assertIn(b"&lt;offline&gt;", html)
        self.assertNotIn(b"private-alias", html)
        log.unlink()
        self.assertEqual(publish(operation, plan, records), 1)
        self.assertEqual(len(list((operation / "snapshots").glob("*.json"))), 2)
        self.assertNotIn(b"href=", (operation / "report.html").read_bytes())
