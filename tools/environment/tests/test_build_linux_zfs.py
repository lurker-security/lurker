"""Exercise OpenZFS staging without downloading, compiling or loading modules."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "build_linux_zfs", Path(__file__).parents[1] / "scripts/build-linux-zfs.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class OpenZFSBuildTests(unittest.TestCase):
    def test_split_headers_must_match_running_release(self):
        with tempfile.TemporaryDirectory() as directory:
            cohort = Path(directory) / "7.3.8-arch1-1"
            build = cohort / "build"
            marker = build / "include/config/kernel.release"
            marker.parent.mkdir(parents=True)
            marker.write_text(cohort.name + "\n")
            self.assertEqual(builder.kernel_paths(cohort), (build, build))
            (cohort / "source").mkdir()
            self.assertEqual(builder.kernel_paths(cohort), (cohort / "source", build))
            marker.write_text("7.3.8-arch1-10\n")
            with self.assertRaisesRegex(ValueError, "matching kernel headers"):
                builder.kernel_paths(cohort)

    def test_module_identity_and_vermagic(self):
        for name, version in (("spl", "7.3 SMP"), ("zfs", "7.3.1 SMP")):
            with self.subTest(name=name, version=version), \
                 patch.object(builder.subprocess, "check_output", side_effect=[name, version]), \
                 self.assertRaisesRegex(ValueError, "zfs module"):
                builder.check_module(Path("zfs.ko"), "7.3")

    def test_no_dependency_on_build_directory_or_private_libraries(self):
        for line in ("(RUNPATH) [/tmp/build]", "(RPATH) [$ORIGIN]", "(NEEDED) [libzfs.so.6]",
                     "(NEEDED) [/home/user/libexample.so]"):
            with self.subTest(line=line), patch.object(builder.subprocess, "check_output", return_value=line), \
                 self.assertRaisesRegex(ValueError, "unstaged"):
                builder.check_utility(Path("zpool"))

    def test_stage_only_selected_modules_and_tools(self):
        def fixture(archive, tree, *, root):
            self.assertEqual(root, "zfs-2.4.5")
            (tree / "module").mkdir(parents=True)
            for name in ("module/spl.ko", "module/zfs.ko", "zfs", "zpool", "mount.zfs", "zdb", "zed"):
                (tree / name).touch()

        def observe(argv, **kwargs):
            if argv[0] == "readelf":
                return "(NEEDED) [libcrypto.so.4]"
            return argv[-1].stem if argv[2] == "name" else builder.os.uname().release + " SMP"

        with tempfile.TemporaryDirectory() as directory, \
             patch.object(builder, "kernel_paths", return_value=("src", "build")), \
             patch.object(builder, "fetch_pinned") as fetch, \
             patch.object(builder, "extract_sdk", side_effect=fixture), \
             patch.object(builder.subprocess, "run") as run, \
             patch.object(builder.subprocess, "check_output", side_effect=observe):
            output = Path(directory) / "result"
            builder.build(output, Path(directory), 2)
            fetch.assert_called_once_with(builder.SOURCE, Path(directory))
            configure = run.call_args_list[0].args[0]
            self.assertIn("--with-linux=src", configure)
            self.assertIn("--with-linux-obj=build", configure)
            self.assertIn("--disable-shared", configure)
            self.assertEqual({str(path.relative_to(output)) for path in output.rglob("*") if path.is_file()},
                             {"modules/spl.ko", "modules/zfs.ko", "sbin/zfs", "sbin/zpool", "sbin/mount.zfs", "sbin/zdb"})
            self.assertEqual(list(Path(directory).iterdir()), [output])
            with self.assertRaisesRegex(ValueError, "new output"):
                builder.build(output, Path(directory), 2)


if __name__ == "__main__":
    unittest.main()
