"""The saved target set governs dispatch, collection and offline verification."""

import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.common.inventory import load_site
from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.source import private_directory
from lurker_build.common.transport.ssh import RemoteCommandError
from lurker_build.engine import cli, report, verify


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.dir / "site.toml"
        self.file.write_text('''output_root = "./results"
parallel_hosts = 3
[defaults]
output_root = "~/output"
build_jobs = 2
[hosts.debian]
ssh = "debian-builder"
[hosts.ubuntu]
ssh = "ubuntu-builder"
[hosts.fedora]
ssh = "fedora-builder"
''')
        self.site = load_site(self.file)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def test_subsets_use_canonical_order_and_reject_empty_unknown_and_duplicate_ids(self):
        self.assertEqual(list(self.site.select().hosts), ["debian", "ubuntu", "fedora"])
        self.assertEqual(list(self.site.select(["fedora", "debian"]).hosts), ["debian", "fedora"])
        for names in ([], ["debian", "debian"], ["macos"], ["../unknown"], "ubuntu"):
            with self.subTest(names=names), self.assertRaises(ValueError):
                self.site.select(names)
        with patch.object(cli, "prepare") as prepare:
            self.assertEqual(cli.main(["all", "--config", str(self.file), "--repo", ".", "--commit", "HEAD",
                                       "--host", "debian", "--host", "macos"]), 64)
            prepare.assert_not_called()

    def test_release_and_recollection_only_touch_the_planned_subset(self):
        root = self.site.roots["build_root"] / ("build-20260101T010203Z-" + "c" * 32)
        packages = self.site.roots["package_root"] / root.name

        def prepare(selected, repo, commit, output):
            private_directory(root)
            plan = dict(schema=1, operation=root.name, hosts={k: vars(v) for k, v in selected.hosts.items()},
                        version="1.2.3", product={}, tools={}, output=str(packages), controls=[],
                        lockfile_sha256="abc", deadline="2099-01-01T00:00:00Z")
            atomic_json(root / "plan.json", plan)
            atomic_json(root / "plan-sha256.json", {"sha256": sha256_file(root / "plan.json")})
            return root

        with (patch.object(cli, "prepare", side_effect=prepare),
              patch.object(cli, "read_plan", side_effect=lambda path: read_json(path / "plan.json")),
              patch("lurker_build.engine.coordinator.SSH", side_effect=RemoteCommandError("sudo", 1)) as ssh):
            self.assertEqual(cli.main(["all", "--config", str(self.file), "--repo", ".", "--commit", "HEAD",
                                       "--host", "fedora", "--host", "debian"]), 2)
            self.assertEqual({call.args[0].id for call in ssh.call_args_list}, {"debian", "fedora"})
            self.assertEqual(cli.main(["collect", "--config", str(self.file), "--operation", root.name]), 2)
            self.assertEqual(ssh.call_count, 2)
        self.assertEqual(set(verify.verify(root, packages)["hosts"]), {"debian", "fedora"})
        self.assertNotIn("ubuntu", (root / "report.html").read_text())
        results = read_json(root / "results.json")
        results["hosts"].pop("debian")
        atomic_json(root / "results.json", results)
        with self.assertRaisesRegex(ValueError, "planned inputs"):
            verify.verify(root, packages)
        with self.assertRaisesRegex(ValueError, "planned targets"):
            report.publish(root, read_json(root / "plan.json"), results["hosts"])
