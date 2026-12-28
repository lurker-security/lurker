import hashlib
from pathlib import Path
import tempfile
import unittest

from lurker_build.engine.staging_cleanup import retire_unix_staging


class StagingCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        self.published = self.root / "evidence.tar.gz"
        self.published.write_bytes(b"verified archive")
        self.sha256 = hashlib.sha256(self.published.read_bytes()).hexdigest()
        self.stage = self.work / "staged"

    def prepare(self, linked=False):
        if linked:
            container = self.work / ".staged-1234_abc"
            container.mkdir(mode=0o700)
            self.stage.symlink_to(container.name + "/prefix")
            target = container / "prefix"
        else:
            target = self.stage
        target.mkdir()
        (target / "package.tar.gz").write_bytes(self.published.read_bytes())
        (target / "payload").write_bytes(b"duplicate extracted files")
        return target

    def retire(self, **options):
        return retire_unix_staging(self.work, self.published, self.sha256, eligible=options.get("eligible", True))

    def test_plain_duplicate_removed_while_archive_and_journal_survive(self):
        self.prepare()
        journal = self.work / "claim.json"
        journal.write_text("original claim")
        result = self.retire()
        self.assertTrue(result["clean"])
        self.assertFalse(self.stage.exists())
        self.assertEqual(self.published.read_bytes(), b"verified archive")
        self.assertEqual(journal.read_text(), "original claim")

    def test_native_publisher_container_removed_without_following_payload_links(self):
        target = self.prepare(linked=True)
        external = self.root / "external"
        external.mkdir()
        (external / "keep").write_text("keep")
        (target / "external-link").symlink_to(external)
        self.assertTrue(self.retire()["clean"])
        self.assertFalse(self.stage.is_symlink())
        self.assertFalse(target.parent.exists())
        self.assertEqual((external / "keep").read_text(), "keep")

    def test_original_or_published_hash_mismatch_preserves_output(self):
        target = self.prepare()
        for path in (target / "package.tar.gz", self.published):
            with self.subTest(path=path):
                original = path.read_bytes()
                path.write_bytes(b"changed")
                self.assertFalse(self.retire()["clean"])
                self.assertTrue(target.is_dir())
                path.write_bytes(original)

    def test_external_alias_and_unexpected_container_contents_are_retained(self):
        target = self.prepare(linked=True)
        extra = target.parent / "unexpected"
        extra.write_text("keep")
        self.assertFalse(self.retire()["clean"])
        self.assertEqual(extra.read_text(), "keep")
        self.stage.unlink()
        self.stage.symlink_to(target)
        self.assertFalse(self.retire()["clean"])
        self.assertTrue(target.exists())

    def test_unclosed_resources_or_unsafe_work_mode_prevent_removal(self):
        self.prepare()
        self.assertFalse(self.retire(eligible=False)["clean"])
        self.work.chmod(0o777)
        self.assertFalse(self.retire()["clean"])
        self.assertTrue(self.stage.exists())

    def test_published_copy_inside_work_or_linked_to_original_is_retained(self):
        target = self.prepare()
        self.assertFalse(retire_unix_staging(self.work, target / "package.tar.gz", self.sha256, eligible=True)["clean"])
        self.published.unlink()
        self.published.hardlink_to(target / "package.tar.gz")
        self.assertFalse(self.retire()["clean"])
        self.assertTrue(target.exists())


if __name__ == "__main__":
    unittest.main()
