"""The package must carry the executable, sources, patches and notices together."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_build.common.formats.unix_stage import check_filesystem_helper
from lurker_build.common.recipes import filesystem_delivery as delivery
from lurker_build.common.records import read_json, sha256_file


def put(path, data=b"test data"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class Delivery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.installed = Path(temp.name) / "installed"
        self.prefix = Path(temp.name) / "stage"
        (self.prefix / "share/lurker/provenance").mkdir(parents=True)
        self.source = Mock()
        self.source.read.return_value = b"test data"

    def validate(self, binary, **selection):
        files = {str(p.relative_to(self.prefix)): {"sha256": sha256_file(p), "executable": bool(p.stat().st_mode & 0o111)}
                 for p in self.prefix.rglob("*") if p.is_file()}

        def check():
            return check_filesystem_helper({"files": files, **selection}, lambda name: read_json(self.prefix / name))

        self.assertEqual(check(), binary)
        for part in ("licenses", "sources", "libexec"):
            name = next(k for k in files if part in Path(k).parts)
            original = files.pop(name)
            with self.assertRaises(ValueError):
                check()
            files[name] = original

    def test_linux(self):
        root = self.installed
        export = root.parent / "export"
        files = {name: {"sha256": put(root / name)} for name in
                 ("lurker-fs", "build-config", "verified-source-inputs.json", "licenses/Linux.txt", "licenses/Linux/GPL")}
        for name in (*delivery.linux_filesystem.RECIPE, "build-config"):
            put(export / name)
        lkl = {"repository": "lkl/linux", "revision": "abc", "sha256": put(export / "sources/lkl-abc.tar.gz")}
        update = {"version": "1", "sha256": put(export / "sources/patch-1.xz")}
        self.source.dependency.return_value = {"lkl": lkl, "stable_patch": update}
        record = {"role": "linux-filesystem", "protocol": 5, "source": ["lkl/linux", "abc"],
                  "source_archive_sha256": lkl["sha256"], "stable_patch": update, "host_fuse": "3",
                  "files": files, "source_inputs": {}, "config_sha256": files["build-config"]["sha256"]}
        put(root / "host-filesystem-source.json", json.dumps(record).encode())
        with patch.object(delivery, "LINUX_PROGRAM", root / "lurker-fs"), patch.object(delivery, "trusted_path"):
            delivery.stage_linux(self.prefix, self.source, export)
            put(export / "sources/patch-1.xz", b"changed")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                delivery.stage_linux(root.parent / "other", self.source, export)
        self.validate(delivery.LINUX_BINARY, os="Linux", bundled_artifacts=["veracrypt-userspace"],
                      userspace_filesystem=delivery.LINUX_CONTRACT)

    def test_freebsd(self):
        root = self.installed
        sources = {"sources/" + name: put(root / "sources" / name) for name in
                   ("linux.tar.gz", "files/patch", "build-freebsd-lkl.py", "freebsd-guardian.json", "guardian.h",
                    "native/freebsd/lkl/host-io.patch", "native/freebsd/lkl/guardian-io.patch")}
        release = {"source_sha256": sources["sources/linux.tar.gz"], "source_revision": "abc", "port_revision": "def",
                   "port_patches": [["files/patch", sources["sources/files/patch"]]]}
        recipe = {"headers": ["guardian.h"], "builder_sha256": [sources["sources/build-freebsd-lkl.py"]]}
        self.source.dependency.side_effect = {"freebsd-guardian": release, "host-builders": {"freebsd": recipe}}.__getitem__
        exe = root / "lklfuse"
        installed = {"path": str(exe), "sha256": put(exe), "manifest": str(root / ".installation.json")}
        record = release | {"guardian_protocol": "freebsd-lkl-guardian-5", "binary_sha256": installed["sha256"],
                            "copying_sha256": put(root / "COPYING"), "sources": sources, "host_fuse": {}}
        put(root / "host-tool.json", json.dumps(record).encode())
        with patch.object(delivery, "observe_installation", return_value=installed):
            delivery.stage_freebsd(self.prefix, self.source)
            recipe["builder_sha256"] = ["0" * 64]
            with self.assertRaisesRegex(ValueError, "builder differs"):
                delivery.stage_freebsd(root.parent / "other", self.source)
            recipe["builder_sha256"] = [sources["sources/build-freebsd-lkl.py"]]
            self.source.read.return_value = b"changed"
            with self.assertRaisesRegex(ValueError, "inventory differs"):
                delivery.stage_freebsd(root.parent / "other", self.source)
        self.validate(delivery.FREEBSD_BINARY, os="FreeBSD", selected_backends=["geli"])
