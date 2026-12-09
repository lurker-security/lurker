"""Check admission of the original writable FreeBSD backing mount."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "ufs2_pefs", Path(__file__).resolve().parents[1] / "test-freebsd-ufs2-pefs.py")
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
