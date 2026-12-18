from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_tcrypt_profile import MissingHeaderObserver, verified_tcrypt_header
from lurker_lab.suites.storage.tcrypt_header import compact_tcrypt_cipher, expected_tcrypt_header, tcrypt_header_profile


COMPACT = (
    b'VERACRYPT header information for /private/source\r\n'
    b'Version:       \t5\r\nDriver req.:\t1.b\r\nSector size:\t512\r\nMK offset:\t131072\r\n'
    b'PBKDF2 hash:\tsha512\r\nCipher chain:\taes\r\nCipher mode:\txts-plain64\r\nMK bits:       \t512\r\n'
)


class CompactHeaderTests(unittest.TestCase):
    def test_compact_report_never_asserts_unobserved_fields(self):
        for cipher in ('aes', 'serpent', 'twofish'):
            packet = COMPACT.replace(b'\taes', b'\t' + cipher.encode())
            self.assertEqual(compact_tcrypt_cipher(packet), cipher)
            self.assertIsNone(tcrypt_header_profile(packet))
        for invalid in (COMPACT.replace(b'VERACRYPT', b'TCRYPT'), COMPACT.replace(b'131072', b'122880'),
                        COMPACT.replace(b'sha512', b'sha256'), COMPACT.replace(b'\taes', b'\taes-twofish'),
                        COMPACT.replace(b'\t512', b'\t1024'), COMPACT + b'Cipher chain:\taes\r\n',
                        COMPACT + b'Flags:\t0x1\r\n', COMPACT + b'Volume size:\t536608767 [bytes]\r\n',
                        COMPACT + COMPACT):
            self.assertIsNone(compact_tcrypt_cipher(invalid))

    def test_compact_dump_requires_same_source_and_both_verified_headers(self):
        case = Mock()
        scope = 'lurker_lab.suites.linux.linux_tcrypt_profile.'
        result = {'status': 'completed', 'protocol_valid': True, 'exit': 0, 'retained': False,
                  'prompts': 1, 'terminal_eof': True, 'tcrypt_header': None, 'tcrypt_compact_cipher': 'aes'}
        header = expected_tcrypt_header('aes')
        expected = header | {'iterations': 500000}
        with tempfile.TemporaryDirectory() as directory, \
             patch(scope + 'header_library', return_value=('link', ('path', 'a' * 64))) as library, \
             patch(scope + 'read_veracrypt_header_regions', return_value={}), \
             patch(scope + 'native_header_profiles') as authenticate:
            image = Path(directory) / 'image'
            image.touch()
            claim = storage_source_record(image.stat())
            credentials = {'secret': b'private-test-credential'}
            def verify(observation=result, original=claim):
                return verified_tcrypt_header(case, observation, 'aes', image, original, **credentials)
            for change in ({'exit': 1}, {'retained': True}, {'prompts': 0}, {'protocol_valid': False},
                           {'terminal_eof': False}, {'tcrypt_compact_cipher': 'serpent'}, {'tcrypt_header': header}):
                self.assertIsNone(verify(result | change))
            self.assertIsNone(verify(original=claim | {'inode': 0}))
            authenticate.assert_not_called()
            for backup in (expected | {'flags': 1}, expected | {'payload_bytes': 0}, expected | {'iterations': 1}):
                authenticate.return_value = {'profiles': {'primary': expected, 'backup': backup},
                                             'library_sha256': 'a' * 64}
                self.assertIsNone(verify())
            case.add_evidence.assert_not_called()
            authenticate.return_value = {'profiles': {'primary': expected, 'backup': expected},
                                         'library_sha256': 'a' * 64}
            self.assertEqual(verify(), header)
            self.assertNotIn('private-test-credential', str(case.add_evidence.call_args))
            credentials = {'key': ((), bytes(range(32)))}
            self.assertEqual(verify(), header)
            self.assertEqual(len(authenticate.call_args.args[2]), 64)
            library.side_effect = MissingHeaderObserver
            with self.assertRaises(MissingHeaderObserver):
                verify()
