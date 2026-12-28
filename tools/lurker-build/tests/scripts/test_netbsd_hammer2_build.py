"""Check HAMMER2 package prerequisites without loading a filesystem."""
import importlib.util
import json
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[2] / "src/backends/build-netbsd-hammer2.py"
spec = importlib.util.spec_from_file_location("netbsd_hammer2_builder", SCRIPT)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class Hammer2PackageTests(unittest.TestCase):
    def test_kernel_and_unprivileged_builder_must_match(self):
        host = dict(sysname="NetBSD", release=builder.RELEASE, machine=builder.ARCH,
                    version=f"NetBSD {builder.RELEASE} (GENERIC) #0")
        with patch.object(builder.os, "uname") as uname, patch.object(builder.os, "geteuid") as uid, \
                patch.object(builder.subprocess, "check_output") as revision:
            uname.return_value = SimpleNamespace(**host)
            uid.return_value = 1300
            revision.return_value = builder.NETBSD["kernel_revision"] + "\n"
            builder.check_host()
            for change in ({"release": "other"}, {"machine": "other"}, {"version": host["version"].replace("GENERIC", "CUSTOM")}):
                uname.return_value = SimpleNamespace(**(host | change))
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "GENERIC"):
                    builder.check_host()
            uname.return_value = SimpleNamespace(**host)
            revision.return_value = "other"
            with self.assertRaisesRegex(ValueError, "GENERIC"):
                builder.check_host()
            uid.return_value = 0
            with self.assertRaisesRegex(ValueError, "unprivileged"):
                builder.check_host()

    def test_replaced_source_archive_fails_before_extraction(self):
        with tempfile.TemporaryDirectory() as root, patch.object(builder.subprocess, "run") as run:
            work = Path(root) / "build"
            work.mkdir()
            for name in ("syssrc.tgz", "src.tgz", "hammer2.tgz"):
                (Path(root) / name).write_bytes(b"unverified input")
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "SHA512 mismatch"):
                    builder.extract(work, Path(root), name)
            run.assert_not_called()

    def test_unverified_build_patch_fails_before_extracting_inputs(self):
        with tempfile.TemporaryDirectory() as root, patch.object(builder, "extract") as extract:
            path = Path(root) / builder.PATCH.name
            path.write_text("unexpected patch")
            work = Path(root) / "build"
            work.mkdir()
            with patch.object(builder, "PATCH", path), self.assertRaisesRegex(ValueError, "patch checksum"):
                builder.compile_sources(work, None)
            extract.assert_not_called()

    def test_build_requires_effective_write_flag_and_private_release_tree(self):
        with tempfile.TemporaryDirectory() as root, patch.object(builder, "extract"), \
                patch.object(builder.subprocess, "check_output") as flags, patch.object(builder.subprocess, "run") as run:
            work = Path(root)
            flags.return_value = "-O2 -DHAMMER2_WRITE_DISABLED"
            with self.assertRaisesRegex(ValueError, "write support"):
                builder.compile_sources(work, None)
            run.assert_called_once()
            self.assertIn("--fuzz=0", run.call_args.args[0])
            self.assertEqual(run.call_args.args[0][-1].read_bytes(), builder.PATCH.read_bytes())
            self.assertIn("HAMMER2_WRITE=yes", flags.call_args.args[0])
            self.assertIn(f"NETBSDSRCDIR={work}/usr/src", flags.call_args.args[0])

    def test_package_includes_upstream_source_and_build_inputs(self):
        def pkg_create(argv, *, check):
            self.assertTrue(check)
            self.assertEqual(argv[0], "/usr/sbin/pkg_create")
            stage = argv[argv.index("-p") + 1]
            plist = argv[argv.index("-f") + 1]
            with tarfile.open(argv[-1], "w:gz") as archive:
                for name in plist.read_text().splitlines():
                    if not name.startswith("@"):
                        archive.add(stage / name, arcname=name)

        with tempfile.TemporaryDirectory() as root, patch.object(builder.subprocess, "run", side_effect=pkg_create), \
                patch.object(builder.subprocess, "check_output", side_effect=["20250101", "x86_64"]):
            work = Path(root)
            source = work / "source"
            files = [source / "src/sys/fs/hammer2/hammer2.kmod", source / "COPYRIGHT",
                     work / "usr/src/sbin/mount/pathadj.c", work / "hammer2.tgz"]
            for tool in builder.TOOLS:
                binary = source / "src/sbin" / tool / tool
                files.extend([binary, binary.with_suffix(".8")])
            for path in files:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(path.name.encode())
            (work / builder.PATCH.name).write_bytes(builder.PATCH.read_bytes())
            builder.package(work, source)
            plist = (work / "PLIST").read_text().splitlines()
            self.assertIn(builder.MODULE, plist)
            prefix = "share/doc/netbsd-hammer2/source"
            for name in ("hammer2.tgz", "pathadj.c", builder.PATCH.name, "inputs.json"):
                self.assertIn(f"{prefix}/{name}", plist)
            packaged = work / "stage" / prefix
            self.assertEqual((packaged / builder.PATCH.name).read_bytes(), builder.PATCH.read_bytes())
            self.assertEqual((packaged / "hammer2.tgz").read_bytes(), (work / "hammer2.tgz").read_bytes())
            self.assertEqual(json.loads((packaged / "inputs.json").read_bytes())["hammer2"], builder.HAMMER2)
