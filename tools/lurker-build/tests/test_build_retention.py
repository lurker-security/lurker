from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.engine.retention import prune_builds
from lurker_build.common.inventory import Host, LAYOUT
from lurker_build.common.records import atomic_json, sha256_file
from lurker_build.common.source import private_directory


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.native = self.root / "worker"
        roots = {key: str(self.native / value) for key, value in LAYOUT.items()}
        host = Host("debian", "fixture", roots, {}, 1, [], False)
        self.site = SimpleNamespace(hosts={"debian": host}, parallel_hosts=1, keep_builds=5,
                                    roots={key: self.root / value for key, value in LAYOUT.items()})

        def local(python, code, args, timeout):
            subprocess.run([python, "-IBc", code, *args], timeout=timeout, check=True)
        prefix = "lurker_build.common.retention."
        self.enterContext(patch(prefix + "SSH", return_value=SimpleNamespace(python=local)))
        self.enterContext(patch(prefix + "resolve", return_value={"python": sys.executable}))
        self.machine = SimpleNamespace(machine="native", home="/unused")
        self.enterContext(patch(prefix + "identify", return_value=self.machine))

    def add(self, number, previous=None):
        name = f"build-202612{number:02}T010203Z-" + "a"*32
        root = private_directory(self.root / "build" / name)
        output = private_directory(self.root / "packages" / name)
        plan = dict(operation=name, output=str(output), controls=[], hosts={"debian": {}})
        if previous:
            plan["reused"] = {"debian": {"operation": previous}}
        atomic_json(root / "plan.json", plan)
        atomic_json(root / "plan-sha256.json", {"sha256": sha256_file(root / "plan.json")})
        item = dict(operation=previous or name, host="debian", status="PASS", package={"bytes": number if not previous else 1},
                    lock_retained=False, retained=[], identity={"machine": "native"})
        atomic_json(output / "manifest.json", {"build": name, "packages": {"debian": item["package"]}})
        atomic_json(root / "results.json", dict(operation=name, hosts={"debian": item}))
        folder = root / "hosts/debian"
        for file in ("terminal.json", "collected.json"):
            atomic_json(folder / file, item)
        if not previous:
            job = private_directory(self.native / "build" / name)
            for path in (folder, job):
                atomic_json(path / "request.json", {"token": name})
            atomic_json(job / "terminal.json", item)
            package = private_directory(self.native / "packages" / name)
            atomic_json(package / "manifest.json", {"packages": {"debian": item["package"]}})
        return root

    def test_expire_both_sides_and_keep_retry_input_until_last_reference(self):
        first = self.add(1)
        retry = self.add(2, first.name)
        rest = [self.add(n) for n in range(3, 7)]
        prune_builds(self.site, rest[-1])
        self.assertFalse(first.exists())
        self.assertFalse((self.native / "build" / first.name).exists())
        self.assertTrue((self.native / "packages" / first.name).is_dir())
        last = self.add(7)
        prune_builds(self.site, last)
        prune_builds(self.site, last)
        self.assertFalse(retry.exists())
        for parent in (self.native, self.root):
            for kind in ("build", "packages"):
                self.assertEqual(sorted(p.name for p in (parent / kind).glob("build-*")),
                                 [p.name for p in rest + [last]])

    def test_replaced_coordinator_release_blocks_both_deletions(self):
        first, *rest = [self.add(n) for n in range(1, 7)]
        release = self.root / "packages" / first.name
        atomic_json(release / "manifest.json", {"build": first.name, "packages": {}})
        with patch("sys.stderr"):
            prune_builds(self.site, rest[-1])
        self.assertTrue(first.exists())
        self.assertTrue(release.exists())
        self.assertTrue((self.native / "packages" / first.name).exists())

    def test_pin_incomplete_transfer_and_replaced_machine_defer_expiry(self):
        first, second, *rest = [self.add(n) for n in range(1, 9)]
        pin = self.root / "packages" / first.name / ".using-round-test"
        pin.touch()
        (second / "hosts/debian/collected.json").unlink()
        self.machine.machine = "other"
        with patch("sys.stderr"):
            prune_builds(self.site, rest[-1])
        self.assertTrue(rest[0].exists())
        self.machine.machine = "native"
        prune_builds(self.site, rest[-1])
        self.assertTrue(first.exists())
        self.assertTrue(second.exists())
        self.assertFalse(rest[0].exists())
        pin.unlink()
        prune_builds(self.site, rest[-1])
        self.assertFalse(first.exists())
