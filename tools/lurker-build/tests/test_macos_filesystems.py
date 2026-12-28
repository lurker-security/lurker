"""Private filesystem stage checks with inert files and synthetic linkage."""

import gzip
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.common.formats import macos_app as app
from lurker_build.common.records import atomic_json


class MacFilesystemStage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        digest = hashlib.sha256(b"source").hexdigest()
        self.release = {
            "lkl": {"tar_sha256": digest},
            "exfat": {"sha256": digest}, "ntfs-3g": {"sha256": digest},
            "ntfs2btrfs": {"sha256": digest},
            "xfsprogs": {"sources": {"xfsprogs.tar.gz": {"sha256": digest}}},
            "patches": {"driver.patch": digest},
        }
        for name in app.FILESYSTEM_HELPERS:
            self.put("Helpers/" + name, b"helper", 0o755)
        for name in app.FILESYSTEM_NOTICES:
            self.put(app.FILESYSTEM_LICENSES + name, b"notice")
        for name in ("exfat.tar.gz", "ntfs-3g.tar.gz", "ntfs2btrfs.tar.gz", "xfsprogs.tar.gz", "driver.patch"):
            self.put(app.FILESYSTEM_SOURCES + name, b"source")
        self.put(app.FILESYSTEM_SOURCES + "lkl.tar.gz", gzip.compress(b"source"))
        self.receipt()

    def put(self, name, data, mode=0o644):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)

    def receipt(self):
        files = {name: info["sha256"] for name, info in app.tree_files(self.root).items()
                 if name != app.FILESYSTEM_MANIFEST}
        atomic_json(self.root / app.FILESYSTEM_MANIFEST, {"schema": 1, "architecture": "arm64",
                                                        "inputs": self.release, "artifacts": files})

    def verify(self, extra=None):
        def native(path, arch):
            library = app.FILESYSTEM_HELPERS[path.name]
            if extra and path.name == "mkntfs":
                library = extra
            return {"filetype": 2, "libraries": [{"name": library}] if library else [], "rpaths": []}
        with patch.object(app, "inputs", return_value=self.release), patch.object(app, "inspect_macho", native):
            app.verify_filesystem_stage(self.root, self.root, "arm64")

    def test_check_binaries_against_build_and_external_linkage(self):
        self.verify()
        for extra in ("/opt/homebrew/lib/libntfs-3g.dylib", "/usr/local/lib/libfuse3.4.dylib"):
            with self.assertRaisesRegex(ValueError, "linkage"):
                self.verify(extra)
        self.put("Helpers/mkntfs", b"replaced", 0o755)
        with self.assertRaisesRegex(ValueError, "artifacts"):
            self.verify()

    def test_fresh_receipt_does_not_override_release_patch(self):
        self.put(app.FILESYSTEM_SOURCES + "driver.patch", b"wrong")
        self.receipt()
        with self.assertRaisesRegex(ValueError, "driver.patch"):
            self.verify()

    def test_missing_notices_rejected(self):
        (self.root / app.FILESYSTEM_LICENSES / "exfat/COPYING").unlink()
        self.receipt()
        with self.assertRaisesRegex(ValueError, "notices"):
            self.verify()
