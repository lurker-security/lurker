"""Check admission of the original writable FreeBSD backing mount."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "ufs2_pefs", Path(__file__).resolve().parents[2] / "src/lurker_lab/suites/native/freebsd_ufs2_pefs.py")
pefs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pefs)


class FreeBSDPEFSBackingTests(unittest.TestCase):
    def test_backing_mount_must_use_the_original_writable_native_provider(self):
        target = Path("/srv/build/lurker/protected/lab/pefs/backing")
        match = f"/dev/md4 {target} ufs rw,noatime 0 0"
        with patch.object(pefs, "native", return_value=match):
            pefs.verify_backing_mount("md4", target)
        with patch.object(pefs, "native", return_value="/dev/md2 / ufs rw 0 0"):
            self.assertFalse(pefs.verify_backing_mount("md4", target, allow_absent=True))
        for listing in (match + f"\n/data {target}/payload pefs rw 0 0", match.replace(str(target), "/other")):
            with patch.object(pefs, "native", return_value=listing), self.assertRaises(RuntimeError):
                pefs.verify_backing_mount("md4", target, allow_absent=True)
        for listing in ("", match.replace("/dev/md4", "/dev/md5"), match.replace("rw,", "ro,"),
                        match.replace(" ufs ", " pefs "), match + "\n" + match):
            with self.subTest(listing=listing), patch.object(pefs, "native", return_value=listing):
                with self.assertRaisesRegex(RuntimeError, "original writable backing mount"):
                    pefs.verify_backing_mount("md4", target)
