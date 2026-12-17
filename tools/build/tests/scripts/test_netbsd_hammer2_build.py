"""Check HAMMER2 package prerequisites without loading a filesystem."""
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[2] / "backends/build-netbsd-hammer2.py"
spec = importlib.util.spec_from_file_location("netbsd_hammer2_builder", SCRIPT)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class Hammer2PackageTests(unittest.TestCase):
    def test_kernel_and_unprivileged_builder_must_match(self):
        host = dict(sysname="NetBSD", release="11.1", machine="amd64", version="NetBSD 11.1 (GENERIC) #0")
        with patch.object(builder.os, "uname") as uname, patch.object(builder.os, "geteuid") as uid, \
                patch.object(builder.subprocess, "check_output") as revision:
            uname.return_value = SimpleNamespace(**host)
            uid.return_value = 1300
            revision.return_value = "1101000000\n"
            builder.check_host()
            for change in ({"release": "11.0"}, {"machine": "arm64"}, {"version": "NetBSD 11.1 (CUSTOM) #0"}):
                uname.return_value = SimpleNamespace(**(host | change))
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "GENERIC"):
                    builder.check_host()
            uname.return_value = SimpleNamespace(**host)
            revision.return_value = "1101000001\n"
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

    def test_build_requires_effective_write_flag_and_private_release_tree(self):
        with tempfile.TemporaryDirectory() as root, patch.object(builder, "extract"), \
                patch.object(builder.subprocess, "check_output") as flags, patch.object(builder.subprocess, "run") as run:
            work = Path(root)
            src = work / f"netbsd_hammer2-{builder.REVISION}/src"
            module = src / "sys/fs/hammer2/Makefile"
            tool = src / "sbin/hammer2/Makefile"
            module.parent.mkdir(parents=True)
            tool.parent.mkdir(parents=True)
            module.write_text('.include "/usr/src/sys/modules/Makefile.inc"\n')
            tool.write_text("LDADD+= -lz\n")
            flags.return_value = "-O2 -DHAMMER2_WRITE_DISABLED"
            with self.assertRaisesRegex(ValueError, "write support"):
                builder.compile_sources(work, None)
            run.assert_not_called()
            self.assertIn("HAMMER2_WRITE=yes", flags.call_args.args[0])
            self.assertIn(f"NETBSDSRCDIR={work}/usr/src", flags.call_args.args[0])
            self.assertIn('"${NETBSDSRCDIR}/sys/modules/Makefile.inc"', module.read_text())
            self.assertIn("-lcrypto -lz", tool.read_text())
