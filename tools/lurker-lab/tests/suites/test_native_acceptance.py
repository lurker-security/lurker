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
        self.enterContext(patch.object(acceptance, "load_site", return_value=SimpleNamespace(output_root=self.output)))
        self.calls = []

    def simulate(self, folder, label, args):
        self.calls.append(label)
        if args[0] == "compare":
            self.assertEqual([path.name for path in args[1:]], ["round-1", "round-2", "round-3"])
            atomic_json(folder / "compare.log", {"differences": []})
            return 2
        pilot = args[0] == "pilot"
        directory = args[4]
        self.assertEqual((directory / "manifest.json").exists(), not pilot)
        path = self.output / ("pilots" if pilot else "rounds") / label
        path.mkdir(parents=True)
        hosts = [label] if pilot else acceptance.HOST_IDS
        assignments = freeze_packages(directory, path / "packages", hosts)
        atomic_json(path / "packages.json", assignments)
        page = self.output / "full-report/index.html"
        page.parent.mkdir(exist_ok=True)
        page.write_bytes(b"report")
        return 1 if label == "debian" else 2

    def test_failed_pilot_preserved_through_three_rounds_and_replay(self):
        def replay(path):
            return dict(round=path.name, verdict="FAIL" if path.name == "debian" else "INCOMPLETE", hosts=[], counts={})

        with patch.object(acceptance, "invoke", self.simulate), patch.object(acceptance, "replay_snapshot", replay), \
                patch.object(acceptance, "full_report", return_value=b"report"):
            result = acceptance.run(self.config, self.packages)
            self.assertEqual(result["exit"], 1)
            self.assertEqual(self.calls, [*acceptance.ORDER, "round-1", "round-2", "round-3", "compare"])
            self.assertEqual(set(self.calls[:11]), set(SUFFIX))
            with self.assertRaisesRegex(ValueError, "fresh"):
                acceptance.run(self.config, self.packages)
