"""Check admission of the original writable FreeBSD backing mount."""

import importlib.util
import os
from pathlib import Path
import runpy
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "ufs2_pefs", Path(__file__).resolve().parents[3] / "qa" / "cases/test-freebsd-ufs2-pefs.py")
pefs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pefs)


class FreeBSDPEFSBackingTests(unittest.TestCase):
    def test_backing_mount_must_use_the_original_writable_native_provider(self):
        target = Path("/var/db/lurker-lab/f04/backing")
        match = f"/dev/md4 {target} ufs rw,noatime 0 0"
        with patch.object(pefs, "native", return_value=match):
            pefs.verify_backing_mount("md4", target)
        for listing in ("", match.replace("/dev/md4", "/dev/md5"), match.replace("rw,", "ro,"),
                        match.replace(" ufs ", " pefs "), match + "\n" + match):
            with self.subTest(listing=listing), patch.object(pefs, "native", return_value=listing):
                with self.assertRaisesRegex(RuntimeError, "original writable backing mount"):
                    pefs.verify_backing_mount("md4", target)

    def test_fuse_backing_has_the_same_device_and_access_requirements(self):
        target = Path("/var/db/lurker-lab/f03/mount")
        with patch.object(pefs, "native", return_value=f"/dev/md4 {target} fusefs rw 0 0"):
            pefs.verify_backing_mount("md4", target, "fusefs")
            with self.assertRaisesRegex(RuntimeError, "original writable backing mount"):
                pefs.verify_backing_mount("md4", target)

    def test_cryfs_backing_ancestors_are_traversable_with_the_administrator_umask(self):
        script = Path(__file__).resolve().parents[3] / "qa" / "cases/test-freebsd-cryfs-backing.py"
        main = runpy.run_path(str(script))["main"]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            def backing(extent, *_):
                self.assertEqual(stat.S_IMODE(extent.stat().st_mode), 0o711)
                self.assertEqual(stat.S_IMODE(extent.parent.stat().st_mode), 0o711)
                return {"status": "passed", "resources_restored": True}

            arguments = [str(script), "--root", str(root), "--login", "test", "--commit", "a" * 40,
                         "--pdf", str(root / "bitcoin.pdf"), "--backing", "ntfs"]
            manifest = '{"target":{"os":"FreeBSD"},"patches":{},"revision":"test"}'
            previous = os.umask(0o077)
            try:
                with (patch("sys.argv", arguments), patch("platform.system", return_value="FreeBSD"),
                      patch("os.geteuid", return_value=0), patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=1001)),
                      patch.object(Path, "read_text", return_value=manifest), patch("builtins.print"),
                      patch.dict(main.__globals__, {"trusted": lambda _: None, "run_backing": backing})):
                    self.assertEqual(main(), 0)
            finally:
                os.umask(previous)
