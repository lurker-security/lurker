import io
from pathlib import Path
import tarfile
import tempfile
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.frozen import freeze_archive
from lurker_lab.suites.inputs_transfer import pack_inputs, unpack_inputs
from test_frozen import frozen_inputs


class NativeInputTransferTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_deterministic_transfer_keeps_the_exact_plan_and_source_identities(self):
        plan, inputs = frozen_inputs()
        frozen = freeze_archive(self.root / "round", plan, inputs)
        first = pack_inputs(self.root / "round", self.root / "first.tar.gz")
        second = pack_inputs(self.root / "round", self.root / "second.tar.gz")
        self.assertEqual(first, second)
        decoded = unpack_inputs(self.root / "first.tar.gz", first["sha256"], self.root / "native-inputs")
        self.assertEqual(decoded, frozen)
        with self.assertRaisesRegex(ValueError, "already exists"):
            unpack_inputs(self.root / "first.tar.gz", first["sha256"], self.root / "native-inputs")

    def test_traversal_links_duplicates_and_special_files_never_enter_native_inputs(self):
        for variant in ("traversal", "symlink", "duplicate", "fifo"):
            path = self.root / (variant + ".tar.gz")
            with tarfile.open(path, "w:gz") as archive:
                member = tarfile.TarInfo("../outside" if variant == "traversal" else "input")
                member.mode = 0o600
                member.size = 1
                if variant == "symlink":
                    member.type, member.linkname, member.size = tarfile.SYMTYPE, "../outside", 0
                if variant == "fifo":
                    member.type, member.size = tarfile.FIFOTYPE, 0
                archive.addfile(member, io.BytesIO(b"x"))
                if variant == "duplicate":
                    archive.addfile(member, io.BytesIO(b"x"))
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                unpack_inputs(path, sha256_file(path), self.root / (variant + "-native"))
        self.assertFalse((self.root / "outside").exists())
