import io
from pathlib import Path
import tarfile
import tempfile
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.bundles import publish_manifest
from lurker_lab.suites.evidence_transfer import pack_bundle, unpack_bundle


class ClosedEvidenceTransferTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_long_native_report_paths_keep_their_exact_manifest_identity(self):
        facts = self.root / "facts"
        path = facts / "native" / ("a" * 64) / "reports/1/hosts/debian/detail.html"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"<p>fixed native report</p>\n")
        bundle = publish_manifest(facts, "round", "debian", "b" * 64)
        target = self.root / "bundle.tar.gz"
        record = pack_bundle(facts, target, "round", "debian", "b" * 64, bundle.manifest_sha256)
        copied = unpack_bundle(target, record["sha256"], self.root / "received", "round", "debian", "b" * 64, bundle.manifest_sha256)
        self.assertEqual(copied.manifest_sha256, bundle.manifest_sha256)
        relative = str(path.relative_to(facts))
        self.assertEqual(copied.read(relative), bundle.read(relative))

    def test_pax_links_special_files_duplicates_and_traversal_are_rejected(self):
        for variant in ("pax", "link", "duplicate", "device", "traversal"):
            target = self.root / (variant + ".tar.gz")
            with tarfile.open(target, "w:gz") as archive:
                member = tarfile.TarInfo("../outside" if variant == "traversal" else "payload")
                member.mode, member.size = 0o600, 1
                if variant == "pax":
                    member.pax_headers = {"SCHILY.xattr.untrusted": "value"}
                if variant == "link":
                    member.type, member.linkname, member.size = tarfile.LNKTYPE, "../outside", 0
                if variant == "device":
                    member.type, member.size = tarfile.CHRTYPE, 0
                archive.addfile(member, io.BytesIO(b"x"))
                if variant == "duplicate":
                    archive.addfile(member, io.BytesIO(b"x"))
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                unpack_bundle(target, sha256_file(target), self.root / (variant + "-received"), "round", "debian", "b" * 64, "c" * 64)
        self.assertFalse((self.root / "outside").exists())
