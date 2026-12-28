from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import Host, LAYOUT
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.suites.retention import after_collection, release_packages, settled
from release_fixture import BUILD, release


class RoundRetention(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.native = self.base / "worker"
        roots = {key: str(self.native / value) for key, value in LAYOUT.items()}
        host = Host("debian", "fixture", roots, {}, 1, [], False)
        self.site = SimpleNamespace(hosts={"debian": host}, parallel_hosts=1, keep_test_rounds=5,
                                    roots={"package_root": self.base / "packages"}, baseline_snapshot=None)
        self.release = release(self.base / "packages", ["debian"])

        def local(python, code, args, timeout):
            subprocess.run([python, "-IBc", code, *args], timeout=timeout, check=True)
        prefix = "lurker_lab.common.retention."
        self.enterContext(patch(prefix + "SSH", return_value=SimpleNamespace(python=local)))
        self.enterContext(patch(prefix + "resolve", return_value={"python": sys.executable}))
        identity = SimpleNamespace(machine="test", home="/unused")
        self.enterContext(patch(prefix + "identify", return_value=identity))

    def add(self, number, transfer="verified", cleanup="clean"):
        name = f"round-202612{number:02}T010203Z-" + "a"*32
        root = private_directory(self.base / "test/rounds" / name)
        (self.release / (".using-" + name)).touch()
        atomic_json(root / "round.json", {"round": name, "hosts": ["debian"]})
        atomic_json(root / "inventory.json", {"build": BUILD})
        atomic_json(root / "packages.json", {})
        plan = sha256_file(root / "round.json")
        receipt = dict(round=name, host="debian", cleanup=cleanup, retained=[], plan_sha256=plan)
        item = dict(host="debian", transfer=transfer, manifest_sha256="b"*64)
        atomic_json(root / "hosts/debian" / ("b"*64) / "host.json", receipt)
        for rev in ("1", "2"):
            atomic_json(root / "reports" / rev / "snapshot.json", dict(round=name, inputs=[item], plan_sha256=plan))
        job = private_directory(self.native / "test/rounds" / name)
        for folder in (private_directory(root / "launch/debian"), job):
            atomic_json(folder / "request.json", dict(token=name, round=name, host={"id":"debian"},
                                                      identity={"machine":"test"}))
        result = private_directory(self.native / "results" / name)
        atomic_json(result / "debian/bundle/host.json", receipt)
        private_directory(self.native / "work/qualification-transfers" / name)
        return root

    def test_recovery_releases_only_the_package_claim_after_both_records_match(self):
        root = self.add(1, cleanup="retained")
        other = self.add(2)
        marker = self.release / (".using-" + root.name)
        folder = root / "recovery/debian"
        proof = dict(schema=1, round=root.name, host="debian", manifest_sha256="b"*64, transaction="c"*32)
        atomic_json(folder / "proof.json", proof)
        release_packages(root, self.site)
        self.assertTrue(marker.exists())
        for change in (dict(round=other.name), dict(host="fedora"), dict(manifest_sha256="d"*64), dict(released=False)):
            atomic_json(folder / "released.json", proof | {"released": True} | change)
            release_packages(root, self.site)
            self.assertTrue(marker.exists())
        atomic_json(folder / "released.json", proof | {"released": True})
        release_packages(root, self.site)
        self.assertFalse(marker.exists())
        self.assertTrue((self.release / (".using-" + other.name)).exists())
        self.assertFalse(settled(root, 2))
        self.assertTrue((root / "reports/2/snapshot.json").exists())

    def test_two_revisions_count_once_and_protect_pending_and_retained(self):
        pending, retained = self.add(1, "pending"), self.add(2, cleanup="retained")
        rounds = [self.add(n) for n in range(3, 10)]
        for root in [pending, retained] + rounds:
            if root.exists():
                after_collection(root, self.site, 2)
        self.assertTrue((self.release / (".using-" + pending.name)).exists())
        self.assertTrue((self.release / (".using-" + retained.name)).exists())
        self.assertFalse((self.release / (".using-" + rounds[-1].name)).exists())
        for parent in (self.base / "test/rounds", self.native / "test/rounds",
                       self.native / "results", self.native / "work/qualification-transfers"):
            self.assertEqual(sorted(p.name for p in parent.iterdir()), [pending.name, retained.name] +
                             [p.name for p in rounds[-5:]])
        self.assertTrue((self.release / "debian/fixture.deb").is_file())
