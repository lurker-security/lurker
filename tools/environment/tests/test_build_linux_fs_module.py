import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("fs_module", Path(__file__).parents[1] / "scripts/build-linux-fs-module.py")
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class LinuxFilesystemModuleTests(unittest.TestCase):
    def test_kernel_patch_level_uses_running_release_or_ubuntu_signature(self):
        for release, version in (("6.12.122+deb13-amd64", "6.12.122"), ("7.3.9-300.fc45.x86_64", "7.3.9"),
                                 ("7.3.8-arch1-1", "7.3.8"), ("6.18.67-gentoo-dist-bin", "6.18.67")):
            self.assertEqual(builder.upstream_version(release, ""), version)
        signature = "Ubuntu 7.3.0-15.15-generic 7.3.5\n"
        self.assertEqual(builder.upstream_version("7.3.0-15-generic", signature), "7.3.5")
        with self.assertRaisesRegex(ValueError, "signature"):
            builder.upstream_version("7.3.0-16-generic", signature)
        with self.assertRaisesRegex(ValueError, "pin the upstream release"):
            builder.upstream_version("7.3.99-arch1-1", "")

    def test_kbuild_and_c_preprocessor_use_the_same_options(self):
        for driver, macro in (("ufs", "UFS_FS_WRITE"), ("ntfs3", "NTFS3_LZX_XPRESS")):
            options = builder.build_options(driver, 'CONFIG_CC_VERSION_TEXT="gcc-13 (SUSE Linux) 13.4.0"')
            self.assertIn("CC=gcc-13", options)
            self.assertIn(f"CONFIG_{macro}=y", options)
            self.assertIn(f"-DCONFIG_{macro}=1", " ".join(options))
            with self.assertRaisesRegex(ValueError, "built-in"):
                builder.build_options(driver, f"CONFIG_{driver.upper()}_FS=y\n")

    def test_native_source_preserves_subdirectories_and_skips_compiled_objects(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(builder, "trusted_path"), \
             patch.object(builder, "fetch_pinned") as fetch:
            cohort = Path(directory) / "6.12.0-160100.9-default"
            source = cohort / "source/fs/ntfs3"
            (source / "lib").mkdir(parents=True)
            for name in ("Makefile", "super.c", "lib/lzx_decompress.c", "lib/xpress_decompress.o"):
                (source / name).write_text(name)
            work = Path(directory) / "work"
            builder.copy_sources(cohort, work, None, "ntfs3")
            fetch.assert_not_called()
            self.assertTrue((work / "lib/lzx_decompress.c").is_file())
            self.assertFalse((work / "lib/xpress_decompress.o").exists())
