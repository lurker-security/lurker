import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from lurker_lab.common.assets import ASSETS, source_path
from lurker_lab.common.source import package_tools
from lurker_lab.common.version import tools_identity


class AssetTests(unittest.TestCase):
    def test_canonical_template_is_included_as_a_derived_verified_zip_asset(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "tools/common/src/lurker_lab"
            package.mkdir(parents=True)
            name, canonical = next(iter(ASSETS.items()))
            template = root / canonical
            template.parent.mkdir(parents=True)
            template.write_bytes(b"canonical report {{ scope }}\n")
            self.assertEqual(source_path(package, name), template)
            identity = {"schema": 1, "commit": "a" * 40, "tree": "b" * 40,
                        "files": {name: hashlib.sha256(template.read_bytes()).hexdigest()}}
            with patch("lurker_lab.common.source.__file__", str(package / "common/source.py")):
                package_tools(root / "tools.zip", identity)
                with zipfile.ZipFile(root / "tools.zip") as archive:
                    self.assertEqual(archive.read("lurker_lab/" + name), template.read_bytes())
                    self.assertEqual(json.loads(archive.read("lurker_lab/_build.json")), identity)
                template.write_bytes(b"changed template")
                with self.assertRaisesRegex(ValueError, "changed after"):
                    package_tools(root / "changed.zip", identity)
                template.unlink()
                with self.assertRaisesRegex(ValueError, "missing or excluded"):
                    package_tools(root / "missing.zip", identity)

    def test_installed_source_distribution_uses_its_packaged_asset(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "lib/python/site-packages/lurker_lab"
            asset = package / "_assets/report.html.j2"
            asset.parent.mkdir(parents=True)
            asset.write_text("packaged template")
            self.assertEqual(source_path(package, "_assets/report.html.j2"), asset)

    def test_checkout_dispatch_excludes_unrelated_tools_and_fixtures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "tools/common/src/lurker_lab"
            for owner in ("environment", "build", "qa"):
                responses = [str(root), "", "a" * 40, "b" * 40, b""]
                with self.subTest(owner=owner), patch("lurker_lab.common.version.files", return_value=package), \
                     patch("lurker_lab.common.version.__file__", str(package / "common/version.py")), \
                     patch("lurker_lab.common.version.subprocess.check_output", side_effect=responses) as git, \
                     patch("lurker_lab.common.version.ASSETS", {"fixture": "tools/qa/cases/fixture"}), \
                     patch("lurker_lab.common.version.source_path", return_value=Path(__file__)):
                    identity = tools_identity(owner)
                    paths = git.call_args_list[1].args[0]
                    relevant = ["tools/common/src/lurker_lab", f"tools/{owner}/src/lurker_lab"]
                    fixtures = ["tools/qa/cases/fixture"] if owner == "qa" else []
                    self.assertEqual(paths[paths.index("--") + 1:], relevant + fixtures)
                    self.assertEqual("fixture" in identity["files"], owner == "qa")

    def test_source_identity_binds_each_asset_and_checks_its_git_status(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "tools/common/src/lurker_lab"
            package.mkdir(parents=True)
            expected = {}
            for name, canonical in ASSETS.items():
                asset = root / canonical
                asset.parent.mkdir(parents=True, exist_ok=True)
                asset.write_text(canonical)
                expected[name] = hashlib.sha256(asset.read_bytes()).hexdigest()
            responses = [str(root), "", "a" * 40, "b" * 40, b""]
            with patch("lurker_lab.common.version.files", return_value=package), \
                 patch("lurker_lab.common.version.__file__", str(package / "common/version.py")), \
                 patch("lurker_lab.common.version.subprocess.check_output", side_effect=responses) as git:
                identity = tools_identity()
                self.assertEqual(identity["files"], expected)
                self.assertTrue(set(ASSETS.values()) <= set(git.call_args_list[1].args[0]))


if __name__ == "__main__":
    unittest.main()
