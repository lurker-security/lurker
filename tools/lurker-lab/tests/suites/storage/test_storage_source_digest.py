import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.file_crypto.file_objects import identity as file_identity
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.storage.storage_source_digest import (VERACRYPT_FILE_BYTES, VERACRYPT_HEADER_REGION,
                                                     storage_fixture_image_hash, veracrypt_header_digests)


class StorageMemberDigestTests(unittest.TestCase):
    def test_peer_digest_requires_its_original_identity(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        image = directory / 'image'
        peer = directory / 'peer'
        image.write_bytes(b'primary member')
        peer.write_bytes(b'second member')
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        original = storage_source_record(peer.lstat())
        self.assertEqual(storage_fixture_image_hash(descriptor, original, name='peer'),
                         hashlib.sha256(b'second member').hexdigest())
        with self.assertRaises(ValueError):
            storage_fixture_image_hash(descriptor, original)
        with self.assertRaises(ValueError):
            storage_fixture_image_hash(descriptor, original, name='../peer')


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
