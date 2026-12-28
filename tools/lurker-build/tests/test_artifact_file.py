import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from lurker_build.engine.artifact_file import publish_artifact


class ArtifactPublicationControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source, self.destination = self.root / 'candidate', self.root / 'evidence/candidate.dmg'
        self.data = b'fixed artifact bytes' * 100001
        self.source.write_bytes(self.data)
        self.sha = hashlib.sha256(self.data).hexdigest()

    def test_streamed_artifact_has_one_private_immutable_publication(self):
        self.assertEqual(publish_artifact(self.source, self.destination, self.sha), {'sha256': self.sha, 'bytes': len(self.data)})
        self.assertEqual(self.destination.read_bytes(), self.data)
        self.assertEqual(self.destination.stat().st_nlink, 1)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            publish_artifact(self.source, self.destination, self.sha)
        self.assertEqual(self.destination.read_bytes(), self.data)
        self.assertFalse(list(self.destination.parent.glob('.artifact-*')))

    def test_changed_or_oversized_input_cannot_publish_partial_evidence(self):
        for sha, limit in [('0' * 64, len(self.data)), (self.sha, len(self.data) - 1)]:
            with self.assertRaises(ValueError):
                publish_artifact(self.source, self.destination, sha, maximum_bytes=limit)
            self.assertFalse(self.destination.exists())
            self.assertFalse(list(self.destination.parent.glob('.artifact-*')))

    def test_symlink_and_hardlinked_input_cannot_become_an_accepted_artifact(self):
        link = self.root / 'link'
        link.symlink_to(self.source.name)
        with self.assertRaises(OSError):
            publish_artifact(link, self.destination, self.sha)
        link.unlink()
        os.link(self.source, link)
        with self.assertRaises(ValueError):
            publish_artifact(self.source, self.destination, self.sha)
        self.assertFalse(self.destination.exists())
