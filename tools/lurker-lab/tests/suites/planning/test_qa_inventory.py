from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lurker_lab.common.inventory import load_site


class InventoryTests(unittest.TestCase):
    def test_runtime_site_needs_no_source_path_or_build_settings(self):
        example = Path(__file__).resolve().parents[4] / "common/tests/fixtures/site-v1.toml"
        with TemporaryDirectory() as directory:
            path = Path(directory) / "site.toml"
            path.write_text("".join(line for line in example.read_text().splitlines(True)
                                    if not line.startswith(("source_root", "build_jobs"))))
            with self.assertRaisesRegex(ValueError, "source_root"):
                load_site(path)
            site = load_site(path, package_qa=True)
            self.assertEqual(len(site.hosts), 11)
            for host in site.hosts.values():
                self.assertEqual(set(host.resolved_roots("/home/user")), {"work_root", "cache_root", "result_root"})
            path.write_text(path.read_text().replace("qa-debian", "qa-arch"))
            with self.assertRaisesRegex(ValueError, "duplicate SSH"):
                load_site(path, package_qa=True)
