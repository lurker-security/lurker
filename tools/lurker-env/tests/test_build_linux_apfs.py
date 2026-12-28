import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).parents[1] / "src/builders/build-linux-apfs.py"
SPEC = importlib.util.spec_from_file_location("build_linux_apfs", SCRIPT)
APFS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(APFS)


class ApfsBuildTests(unittest.TestCase):
    def test_module_must_match_name_and_exact_release(self):
        from lurker_env.common.recipes.linux_experimental import check_module

        for name, release in (("apfs", "7.3.0"), ("other", "7.3.0-15-generic")):
            with self.subTest(name=name, release=release), \
                 patch.object(APFS.subprocess, "check_output", side_effect=[name, release + " SMP"]), \
                 self.assertRaisesRegex(ValueError, "Expected apfs.ko"):
                check_module("apfs.ko", "7.3.0-15-generic")

    def test_formatter_must_write_container_magic_and_never_reuse_an_image(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(APFS.subprocess, "run") as run:
            image = Path(directory) / "test.img"
            with self.assertRaisesRegex(ValueError, "APFS container"):
                APFS.check_formatter("mkapfs", image)
            with self.assertRaises(FileExistsError):
                APFS.check_formatter("mkapfs", image)
            run.assert_called_once()

    def test_modified_source_in_cache_stops_before_build_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(Path, "is_file", return_value=True), patch.object(APFS.subprocess, "run") as run:
            root = Path(directory)
            source = root / APFS.SOURCES["linux-apfs-rw"]["sha256"]
            source.write_bytes(b"invalid archive")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                APFS.build(root / "output", root, 2)
            run.assert_not_called()
            self.assertEqual(list(root.iterdir()), [source])
