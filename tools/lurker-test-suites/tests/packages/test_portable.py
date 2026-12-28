from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.packages import SUFFIX, target
from lurker_lab.common.records import sha256_file
from lurker_lab.suites.packages.portable import READERS, inspect_assignment


class PortableDispatch(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.frozen = self.root
        self.records = {}
        self.hosts = {}
        for host in HOST_IDS:
            folder = self.root / host
            folder.mkdir()
            (folder / ("candidate" + SUFFIX[host])).write_bytes(host.encode())
            native = target(host)
            self.hosts[host] = SimpleNamespace(host_id=host, system=native["os"],
                                               distribution=native["distribution"], arch=native["arch"])
            path = folder / ("candidate" + SUFFIX[host])
            self.records[host] = native | dict(version=None, product_commit=None, bytes=len(host),
                                               sha256=sha256_file(path), path=str(path.relative_to(self.root)))
        self.observed = dict(files={"bin/lurker": {}}, native={}, version="1", product_commit=None)

    def test_dispatch_all_direct_inputs(self):
        for host, identity in self.hosts.items():
            with self.subTest(host=host), patch.object(READERS[host], "inspect_package", return_value=self.observed) as read:
                record = self.records[host]
                scratch = self.root / ("work-" + host)
                result = inspect_assignment(self.frozen, record, identity, scratch)
                read.assert_called_once_with(self.frozen / record["path"], identity, scratch, product_commit=None)
                self.assertIsNone(result["product_commit"])
                self.assertEqual(result["version"], "1")
                self.assertEqual(result["sha256"], record["sha256"])

    def test_reject_before_reader(self):
        record = self.records["debian"]
        with patch.object(READERS["debian"], "inspect_package") as read:
            for change in ({"path": "debian/../other"}, {"arch": "arm64"}, {"bytes": 9}, {"sha256": "f"*64}):
                with self.assertRaises(ValueError):
                    inspect_assignment(self.frozen, record | change, self.hosts["debian"], self.root / "bad")
            read.assert_not_called()

    def test_compare_revision_and_version(self):
        record = dict(self.records["ubuntu"], product_commit="a"*40, version="1")
        for index, observation in enumerate(({"version": "2"}, {"product_commit": "b"*40}, {"files": {}})):
            with patch.object(READERS["ubuntu"], "inspect_package", return_value=self.observed | observation):
                with self.assertRaises(ValueError):
                    inspect_assignment(self.frozen, record, self.hosts["ubuntu"], self.root / str(index))

    def test_mutation_during_inspection(self):
        def mutate(path, *args, **kwargs):
            path.write_bytes(b"changed")
            return self.observed

        with patch.object(READERS["fedora"], "inspect_package", side_effect=mutate):
            with self.assertRaisesRegex(ValueError, "frozen bytes"):
                inspect_assignment(self.frozen, self.records["fedora"], self.hosts["fedora"], self.root / "tmp")
