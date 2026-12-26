from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from release_fixture import BUILD, release
from lurker_lab.common.packages import read_release, SUFFIX
from lurker_lab.common.records import atomic_json, sha256_file
import run_native_acceptance as acceptance


class NativeSequenceTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = root / "results"
        self.config = root / "site.toml"
        self.config.write_bytes(b"test")
        self.packages = release(root / "packages", SUFFIX)
        self.enterContext(patch.object(acceptance, "tools_identity", return_value={"commit": "a"*40}))
        self.enterContext(patch.object(acceptance, "load_site", return_value=SimpleNamespace(roots={"test_root": self.output, "package_root": self.packages.parent})))
        self.calls = []

    def test_invokes_checkout_launcher(self):
        folder = self.config.parent
        with patch.object(acceptance.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            acceptance.invoke(folder, "round", ["all", "--config", self.config])
        launcher = Path(__file__).resolve().parents[1] / "lurker_test.py"
        self.assertEqual(run.call_args.args[0], [str(launcher), "all", "--config", str(self.config)])

    def simulate(self, folder, label, args):
        self.calls.append(label)
        self.assertEqual(args[:3], ["all", "--config", self.config])
        path = self.output / "rounds" / label
        path.mkdir(parents=True)
        self.assertEqual(args[3:], ["--build", BUILD])
        self.inputs, _ = read_release(self.packages, SUFFIX)
        page = path / "reports/2/report/index.html"
        page.parent.mkdir(parents=True)
        page.write_bytes(b"report")
        return 1

    def test_one_round_preserves_failure_without_pilots_or_retries(self):
        def replay(path):
            hosts = {name: {"package": item["sha256"], "command_audit": {"absent_receipts": 0, "out_of_scope": []}}
                     for name, item in self.inputs.items()}
            return dict(round=path.name, revisions=[1, 2], verdict="FAIL", hosts=hosts, suite="a"*40)

        with (patch.object(acceptance, "invoke", self.simulate), patch.object(acceptance, "read_repeat", replay),
              patch.object(acceptance, "verify_package",
                           return_value=dict(scope="round", round="round", verdict="FAIL")) as verify):
            result = acceptance.run(self.config, BUILD)
            package = self.output / "rounds/round/reports/2/report"
            verify.assert_called_once_with(package)
            self.assertEqual(result["report_sha256"], sha256_file(package / "index.html"))
            self.assertEqual(result["exit"], 1)
            self.assertEqual(self.calls, ["round"])
            self.assertEqual(set(result["command_audit"]), set(SUFFIX))
            with self.assertRaisesRegex(ValueError, "fresh"):
                acceptance.run(self.config, BUILD)
