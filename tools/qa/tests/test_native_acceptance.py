from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.packages import freeze_packages, SUFFIX, target
from lurker_lab.common.records import atomic_json, sha256_file
import run_native_acceptance as acceptance


class NativeSequenceTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = root / "results"
        self.config = root / "site.toml"
        self.config.write_bytes(b"test")
        self.packages = root / "packages"
        records = {}
        for host, suffix in SUFFIX.items():
            path = self.packages / host / ("fixture" + suffix)
            path.parent.mkdir(parents=True)
            path.write_bytes(host.encode())
            records[host] = target(host) | dict(version="1", path=str(path.relative_to(self.packages)),
                                                product_commit=None, bytes=len(host), sha256=sha256_file(path))
        atomic_json(self.packages / "manifest.json", {"schema": 1, "packages": records})
        self.enterContext(patch.object(acceptance, "files")).return_value.joinpath.return_value.is_file.return_value = True
        self.enterContext(patch.object(acceptance, "tools_identity", return_value={"commit": "a"*40}))
        self.enterContext(patch.object(acceptance, "load_site", return_value=SimpleNamespace(output_root=self.output, roots={})))
        self.calls = []

    def simulate(self, folder, label, args):
        self.calls.append(label)
        self.assertEqual(args[:3], ["all", "--config", self.config])
        path = self.output / "rounds" / label
        path.mkdir(parents=True)
        self.inputs = freeze_packages(args[4], path / "packages")
        page = self.output / "full-report/index.html"
        page.parent.mkdir(exist_ok=True)
        page.write_bytes(b"report")
        return 1

    def test_one_round_preserves_failure_without_pilots_or_retries(self):
        def replay(path):
            hosts = {name: {"package": item["sha256"], "command_audit": {"absent_receipts": 0, "out_of_scope": []}}
                     for name, item in self.inputs.items()}
            return dict(round=path.name, verdict="FAIL", hosts=hosts, suite="a"*40)

        with (patch.object(acceptance, "invoke", self.simulate), patch.object(acceptance, "read_repeat", replay),
              patch.object(acceptance, "full_report", return_value=b"report")):
            result = acceptance.run(self.config, self.packages)
            self.assertEqual(result["exit"], 1)
            self.assertEqual(self.calls, ["round"])
            self.assertEqual(set(result["command_audit"]), set(SUFFIX))
            with self.assertRaisesRegex(ValueError, "fresh"):
                acceptance.run(self.config, self.packages)
