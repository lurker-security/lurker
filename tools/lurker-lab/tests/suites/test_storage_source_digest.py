import hashlib
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.file_objects import identity as file_identity
from lurker_lab.suites.storage_source_digest import (VERACRYPT_FILE_BYTES, VERACRYPT_HEADER_REGION,
                                                     veracrypt_header_digests)


class VeraCryptHeaderDigestTests(unittest.TestCase):
    def test_both_header_regions_come_from_the_original_regular_file(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        image = directory / 'image'
        first, last = b'A' * VERACRYPT_HEADER_REGION, b'B' * VERACRYPT_HEADER_REGION
        with image.open('xb') as stream:
            stream.write(first)
            stream.seek(VERACRYPT_FILE_BYTES - VERACRYPT_HEADER_REGION)
            stream.write(last)
        original = file_identity(image.lstat())
        expected = {'primary': hashlib.sha256(first).hexdigest(), 'backup': hashlib.sha256(last).hexdigest()}
        self.assertEqual(veracrypt_header_digests(image, original), expected)
        clone = directory / 'clone'
        image.rename(clone)
        image.symlink_to(clone)
        with self.assertRaises(OSError):
            veracrypt_header_digests(image, original)
