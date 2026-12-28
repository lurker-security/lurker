import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.dependencies import DIRECTORY
from lurker_lab.common.recipes.linux_filesystem import RECIPE, share_lkl_archives
from lurker_lab.common.source import private_directory
from lurker_lab.environment.build_inputs import fingerprint
from lurker_lab.environment.linux_filesystem import prepare


class LinuxFilesystemTests(unittest.TestCase):
    def test_lkl_download_survives_a_new_build_key_and_is_rechecked(self):
        revision = "a" * 40
        archive = f"lkl-{revision}.tar.gz"
        digest = hashlib.sha256(b"pinned").hexdigest()
        with tempfile.TemporaryDirectory() as directory, patch("urllib.request.build_opener") as network:
            root = Path(directory)
            manifest = root / DIRECTORY / "linux-filesystem.json"
            manifest.parent.mkdir(parents=True)
            patch_digest = hashlib.sha256(b"stable").hexdigest()
            manifest.write_text(json.dumps({
                "lkl": {"repository": "lkl/linux", "revision": revision, "sha256": digest},
                "stable_patch": {"version": "1.0", "sha256": patch_digest},
            }))
            downloads = private_directory(root / "downloads")
            (downloads / digest).write_bytes(b"pinned")
            (downloads / patch_digest).write_bytes(b"stable")
            for build in ("one", "two"):
                directory = private_directory(root / build / "sources")
                share_lkl_archives(root, directory, downloads)
                self.assertTrue((directory / archive).samefile(downloads / digest))
                self.assertTrue((directory / "patch-1.0.xz").samefile(downloads / patch_digest))
                self.assertFalse((directory / "patched").exists())
                (directory / "patched").mkdir()
            (downloads / digest).write_bytes(b"damaged")
            third = private_directory(root / "three" / "sources")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                share_lkl_archives(root, third, downloads)
            self.assertFalse((third / archive).exists())
            network.assert_not_called()

    def test_checkout_includes_the_driver_builder_and_source_helper_in_its_cache_key(self):
        source = Path(__file__).resolve().parents[3]
        _, inputs = fingerprint(source, RECIPE, {})
        self.assertIn("tools/lurker-env/src/builders/build-host-filesystem.py", inputs["files"])
        self.assertIn("tools/lurker-env/src/lurker_env/common/dependencies/linux-filesystem.json", inputs["files"])
        self.assertNotIn("lurker/native/linux/userspace/patches/veracrypt.patch", inputs["files"])
        self.assertIn("tools/lurker-env/src/lurker_env/common/linux_sources.py", inputs["files"])
        self.assertIn("lurker/native/linux/userspace/patches/lkl.patch", inputs["files"])

    def test_success_releases_only_the_new_source_and_object_tree(self):
        for preexisting, retry in ((False, False), (True, False), (False, True)):
            with self.subTest(preexisting=preexisting, retry=retry), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                key = "b" * 64
                work = root / "prerequisites/linux-filesystem" / key
                sources = work / "sources"
                if preexisting or retry:
                    private_directory(sources)
                if retry:
                    (work / "build.json").write_text(json.dumps({"status": "started", "fingerprint": key, "owns_sources": True}))

                def command(step, argv, *args, **kwargs):
                    if step == "build-linux-filesystem":
                        self.assertIn("--offline", argv)
                        (sources / "object").write_bytes(b"scratch")
                        (work / "output").mkdir()

                installed = {"path": "/usr/local/libexec/lurker-fs"}
                with patch("lurker_lab.environment.linux_filesystem.fingerprint", return_value=(key, {})), \
                     patch("lurker_lab.environment.linux_filesystem.observe_installation", side_effect=[None, installed]), \
                     patch("shutil.disk_usage", return_value=SimpleNamespace(free=20 * 1024**3)), \
                     patch("lurker_lab.environment.linux_filesystem.share_lkl_archives"), \
                     patch("lurker_lab.environment.linux_filesystem.command", side_effect=command), \
                     patch("lurker_lab.environment.linux_filesystem.marker", return_value={"exit": 0, "marker": "lurker-userspace-5"}), \
                     patch("lurker_lab.environment.linux_filesystem.install", return_value={"observed": {"changed": True}}):
                    prepare(SimpleNamespace(tools={"python": "/native/python"}, build_jobs=1), SimpleNamespace(system="Linux"),
                            {"cache_root": str(root)}, root, {}, {}, {}, {"operation": "fixture"}, root, apply=True)
                self.assertEqual(sources.exists(), preexisting)
                self.assertTrue((work / "output/lab-inputs.json").is_file())

    def test_wrong_private_protocol_cannot_reach_administrator_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = "a" * 64
            output = private_directory(root / "cache/prerequisites/linux-filesystem" / key / "output")
            with patch("lurker_lab.environment.linux_filesystem.fingerprint", return_value=(key, {})), \
                 patch("lurker_lab.environment.linux_filesystem.observe_installation", return_value=None), \
                 patch("shutil.disk_usage", return_value=SimpleNamespace(free=20 * 1024**3)), \
                 patch("lurker_lab.environment.linux_filesystem.command"), \
                 patch("lurker_lab.environment.linux_filesystem.marker", return_value={"exit": 0, "marker": "lurker-userspace-4"}), \
                 patch("lurker_lab.environment.linux_filesystem.install") as install:
                with self.assertRaisesRegex(ValueError, "before administrator"):
                    prepare(SimpleNamespace(tools={"python": "/native/python"}), SimpleNamespace(system="Linux"),
                            {"cache_root": str(root / "cache")}, root, {}, {}, {}, {"operation": "fixture"}, root, apply=True)
                install.assert_not_called()

    def test_insufficient_space_blocks_before_build_or_install(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.linux_filesystem.fingerprint", return_value=("a" * 64, {})), \
             patch("lurker_lab.environment.linux_filesystem.observe_installation", return_value=None), \
             patch("shutil.disk_usage", return_value=SimpleNamespace(free=1)), \
             patch("lurker_lab.environment.linux_filesystem.command") as command, \
             patch("lurker_lab.environment.linux_filesystem.install") as install:
            changes, capability, record = prepare(None, SimpleNamespace(system="Linux"), {"cache_root": directory},
                                                   Path(directory), None, {}, {}, {}, Path(directory), apply=True)
            self.assertEqual(changes, [])
            self.assertEqual(capability["status"], "blocked")
            self.assertEqual(capability["observed"]["free_bytes"], 1)
            self.assertEqual(record["fingerprint"], "a" * 64)
            command.assert_not_called()
            install.assert_not_called()

    def test_verify_cannot_allocate_or_build_a_missing_driver(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.linux_filesystem.observe_installation", return_value=None), \
             patch("lurker_lab.environment.linux_filesystem.command") as command:
            changes, capability, _ = prepare(None, SimpleNamespace(system="Linux"), {}, None, None, {}, {}, {},
                                              Path(directory), apply=False)
            self.assertEqual(changes, [])
            self.assertEqual(capability["status"], "blocked")
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
