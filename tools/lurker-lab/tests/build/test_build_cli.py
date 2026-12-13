import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.build import cli
from lurker_lab.common.records import read_json
from lurker_lab.common.ssh import RemoteCommandError


class BuildCliTests(unittest.TestCase):
    def test_rejected_hosts_and_offline_replay(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        site = root / "site.toml"
        site.write_bytes((Path(__file__).resolve().parents[2] / "examples/site.toml").read_bytes())
        folder = root / "results/builds" / ("build-20260101T000000Z-" + "a" * 32)
        folder.mkdir(parents=True, mode=0o700)
        plan = dict(schema=1, operation=folder.name, version="1.2.3", product={}, tools={},
                    output=str(root / "packages"), lockfile_sha256="abc", deadline="2099-01-01T00:00:00Z",
                    hosts={k: vars(v) for k, v in cli.load_site(site).hosts.items()})
        self.enterContext(patch.object(cli, "prepare", return_value=folder))
        self.enterContext(patch.object(cli, "read_plan", return_value=plan))
        ssh = self.enterContext(patch("lurker_lab.build.coordinator.SSH", side_effect=RemoteCommandError("sudo", 1)))
        output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.assertEqual(cli.main(["all", "--config", str(site), "--repo", ".", "--commit", "HEAD",
                                   "--output", plan["output"]]), 2)
        self.assertEqual(output.getvalue().splitlines()[0], folder.name)
        self.assertEqual(ssh.call_count, 11)
        results = folder / "results.json"
        self.assertEqual(len(read_json(results)["hosts"]), 11)
        self.assertEqual(read_json(root / "packages/manifest.json")["packages"], {})
        report = folder / "report.html"
        original = report.read_bytes()
        report.unlink()
        site.unlink()
        self.assertEqual(cli.main(["report", "--results", str(results)]), 2)
        self.assertEqual(original, report.read_bytes())
        self.assertEqual(ssh.call_count, 11)
