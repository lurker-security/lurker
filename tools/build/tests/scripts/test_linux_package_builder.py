"""Linux package selections retain their actual native/userspace artifact route."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))
spec = importlib.util.spec_from_file_location("linux_builder", Path(__file__).resolve().parents[2] / "packaging/build-linux-package.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class NativeSelection(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.prefix = Path(temporary.name)
        (self.prefix / "bin").mkdir()
        for product in builder.PRODUCTS:
            path = self.prefix / "bin" / product
            path.write_bytes(b"test executable")
            path.chmod(0o755)
        self.helper = self.prefix / builder.STAGE.filesystem_delivery.LINUX_BINARY
        workers = [self.prefix / "libexec/lurker/backends" / name
                   for kind in ("luks-userspace", "veracrypt-userspace") for name in builder.STAGE.ENTRY[kind]]
        for path in [self.helper, *workers]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"test executable")
            path.chmod(0o755)
        self.manifest = {"selected_backends": sorted(builder.REQUIRED_BACKENDS),
                         "bundled_artifacts": sorted(builder.REQUIRED_ARTIFACTS),
                         "desktop_runtime": {"renderer": "software"},
                         "userspace_filesystem": {"bundled": True, "helper": "lurker-fs", "protocol": 5,
                            "contract": "private-crypto-external-filesystem"}}

    def test_native_layout_and_rpm_own_only_the_desktop_files(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            image = work / "root"
            builder.copy_layout(self.prefix, image)
            config = "usr/lib/tmpfiles.d/lurker.conf"
            self.assertEqual((image / config).read_bytes(), (Path(__file__).resolve().parents[4] / "lurker/native/linux/lurker.conf").read_bytes())
            desktop = {str(p.relative_to(image / "usr")) for p in (image / "usr/share").rglob("*") if p.is_file()}
            self.assertEqual(len(desktop), 13)
            self.assertEqual(desktop, set(builder.unix_paths().values()))
            self.assertIn("share/icons/hicolor/512x512@2/apps/io.lurker.desktop.png", desktop)
            self.assertIn("share/icons/hicolor/scalable/apps/io.lurker.desktop.svg", desktop)
            self.assertIn("share/applications/io.lurker.desktop.desktop", desktop)
            package = work / "RPMS/x86_64/lurker-test.rpm"
            package.parent.mkdir(parents=True)
            package.touch()
            with patch.object(builder, "glibc_floor", return_value="2.39"), patch.object(builder.subprocess, "run"):
                builder.build_rpm(image, work / "candidate.rpm", "0.1.0", self.manifest, "fedora")
            files = (work / "lurker.spec").read_text().split("%files")[1].splitlines()
            self.assertIn("/" + config, files)
            self.assertEqual({line for line in files if line.startswith("/usr/share")}, {"/usr/" + p for p in desktop})

    def test_requires_the_bundled_filesystem_helper(self):
        builder.require_full_package(self.prefix, self.manifest)
        self.helper.unlink()
        with self.assertRaisesRegex(ValueError, "executable"):
            builder.require_full_package(self.prefix, self.manifest)

    def test_rejects_missing_ambiguous_and_unknown_artifacts(self):
        for artifacts in (builder.REQUIRED_ARTIFACTS - {"veracrypt-userspace"},
                          builder.REQUIRED_ARTIFACTS | {"veracrypt-create"},
                          builder.REQUIRED_ARTIFACTS | {"unknown"}):
            with self.subTest(artifacts=artifacts):
                self.manifest["bundled_artifacts"] = sorted(artifacts)
                with self.assertRaisesRegex(ValueError, "full Linux package"):
                    builder.require_full_package(self.prefix, self.manifest)

    def test_rejects_misplaced_helper_or_fuse_and_missing_contract(self):
        for name in ("lurker-fs", "lklfuse", "libfuse3.so.4"):
            path = self.prefix / name; path.write_bytes(b"forbidden")
            with self.assertRaisesRegex(ValueError, "must not bundle"):
                builder.require_full_package(self.prefix, self.manifest)
            path.unlink()
        self.manifest["userspace_filesystem"]["protocol"] = 4
        with self.assertRaisesRegex(ValueError, "bundled filesystem contract"):
            builder.require_full_package(self.prefix, self.manifest)
        del self.manifest["userspace_filesystem"]
        with self.assertRaisesRegex(ValueError, "bundled filesystem contract"):
            builder.require_full_package(self.prefix, self.manifest)

    def test_requires_all_products_and_desktop_runtime(self):
        self.manifest["desktop_runtime"] = None
        with self.assertRaisesRegex(ValueError, "desktop runtime"):
            builder.require_full_package(self.prefix, self.manifest)
        self.manifest["desktop_runtime"] = {"renderer": "software"}
        (self.prefix / "bin/lurker-helper").unlink()
        with self.assertRaisesRegex(ValueError, "executable"):
            builder.require_full_package(self.prefix, self.manifest)


if __name__ == "__main__":
    unittest.main()
