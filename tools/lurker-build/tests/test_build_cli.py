import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.engine import cli
from lurker_build.common.records import read_json
from lurker_build.common.transport.ssh import RemoteCommandError, RemoteError


class BuildCliTests(unittest.TestCase):
    def test_default_site_is_used_before_dispatch(self):
        with patch("lurker_build.engine.cli.load_site", side_effect=ValueError("missing site")) as load, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["all", "--repo", ".", "--commit", "HEAD"]), 64)
        self.assertEqual(load.call_count, 1)
        self.assertEqual(load.call_args.args[0].resolve(), Path(__file__).resolve().parents[1] / "conf/site.toml")

    def test_release_retry_checks_only_hosts_that_need_workers(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        site = root / "site.toml"
        site.write_bytes((Path(__file__).parent / "fixtures/local-site.toml").read_bytes())
        original = root / "results/build" / ("build-20260101T000000Z-" + "a" * 32)
        original.mkdir(parents=True, mode=0o700)
        plan = {"hosts": {"debian": {}, "openbsd": {}}}
        jobs = [dict(operation=original.name, host=name, status=status, active=False, uncertain=False)
                for name, status in (("debian", "PASS"), ("openbsd", "ERROR"))]
        jobs.append(dict(operation="other", host="debian", status="RUNNING", active=True, uncertain=False))
        self.enterContext(patch("lurker_build.center.history.jobs", return_value=(jobs, [])))
        self.enterContext(patch.object(cli, "read_plan", return_value=plan))
        prepare = self.enterContext(patch.object(cli, "prepare", return_value=root / "retry"))
        self.enterContext(patch.object(cli, "execute", return_value=0))
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        args = ["retry", "--config", str(site), "--repo", ".", "--commit", "HEAD", "--operation", original.name]
        self.assertEqual(cli.main(args), 0)
        self.assertEqual(set(prepare.call_args.args[0].hosts), set(plan["hosts"]))
        jobs[-1]["host"] = "openbsd"
        self.assertEqual(cli.main(args), 64)
        prepare.assert_called_once()

    def test_source_validation_reports_without_package_directory(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        site = Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml"
        plan = dict(schema=1, operation=root.name, version="1.2.3", product={}, tools={}, output=None,
                    controls=["B01", "B02", "B03", "R05"], lockfile_sha256="abc",
                    deadline="2099-01-01T00:00:00Z", hosts={k: vars(v) for k, v in cli.load_site(site).hosts.items()})
        prepare = self.enterContext(patch.object(cli, "prepare", return_value=root))
        self.enterContext(patch.object(cli, "read_plan", return_value=plan))
        self.enterContext(patch("lurker_build.engine.coordinator.SSH", side_effect=RemoteCommandError("sudo", 1)))
        self.enterContext(patch("lurker_build.engine.report.publish_manifest", side_effect=AssertionError))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.assertEqual(cli.main(["validate", "--config", str(site), "--repo", ".", "--commit", "HEAD"]), 2)
        self.assertIsNone(prepare.call_args.args[-1])
        results = read_json(root / "results.json")
        self.assertEqual(results["controls"], plan["controls"])
        self.assertEqual(len(results["hosts"]), 11)
        self.assertEqual((root / "report.html").read_bytes(), cli.render(results))

    def test_rejected_hosts_and_offline_replay(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        site = root / "site.toml"
        site.write_bytes((Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml").read_bytes())
        folder = root / "results/build" / ("build-20260101T000000Z-" + "a" * 32)
        folder.mkdir(parents=True, mode=0o700)
        plan = dict(schema=1, operation=folder.name, version="1.2.3", product={}, tools={},
                    output=str(root / "packages"), lockfile_sha256="abc", deadline="2099-01-01T00:00:00Z",
                    hosts={k: vars(v) for k, v in cli.load_site(site).hosts.items()})
        self.enterContext(patch.object(cli, "prepare", return_value=folder))
        self.enterContext(patch.object(cli, "read_plan", return_value=plan))
        # An unreachable host that reconnects and rejects sudo has the same
        # prerequisite problem as one that was reachable on its first probe.
        replies = [RemoteError("disconnected")] + [RemoteCommandError("sudo", 1) for _ in range(11)]
        self.enterContext(patch("lurker_build.common.transport.contact.time.sleep"))
        ssh = self.enterContext(patch("lurker_build.engine.coordinator.SSH", side_effect=replies))
        output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        progress = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.assertEqual(cli.main(["all", "--config", str(site), "--repo", ".", "--commit", "HEAD",
                                   "--output", plan["output"]]), 2)
        self.assertEqual(output.getvalue().splitlines()[0], folder.name)
        self.assertIn("BUILD BLOCKED — 0 ready, 11 blocked, 0 failed", output.getvalue())
        self.assertTrue((folder / "summary.log").is_file())
        self.assertTrue((folder / "hosts/freebsd/host.log").is_file())
        self.assertNotIn("\x1b", (folder / "summary.log").read_text())
        self.assertEqual(ssh.call_count, 12)
        results = folder / "results.json"
        self.assertEqual(len(read_json(results)["hosts"]), 11)
        self.assertEqual({item["status"] for item in read_json(results)["hosts"].values()}, {"BLOCKED"})
        self.assertEqual(read_json(root / "packages/manifest.json")["packages"], {})
        report = folder / "report.html"
        original = report.read_bytes()
        self.assertEqual(cli.main(["collect", "--config", str(site), "--operation", folder.name]), 2)
        self.assertEqual(report.read_bytes(), original)
        self.assertEqual(ssh.call_count, 12)
        report.unlink()
        site.unlink()
        self.assertEqual(cli.main(["report", "--results", str(results)]), 2)
        self.assertEqual(original, report.read_bytes())
        self.assertEqual(ssh.call_count, 12)
