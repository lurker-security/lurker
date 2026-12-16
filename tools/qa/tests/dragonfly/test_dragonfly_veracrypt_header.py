import ctypes
import ctypes.util
import hashlib
import struct
import unittest
import zlib

from lurker_lab.suites.dragonfly.dragonfly_veracrypt_header import (
    CIPHERS, ITERATIONS, XTS_MODE, HeaderCipher, decode_header_metadata, keyfile_header_credential,
)
from lurker_lab.suites.storage.tcrypt_header import expected_tcrypt_header


def header_contents():
    header = bytearray(448)
    header[192:] = bytes(range(256))
    struct.pack_into('>4sHHI', header, 0, b'VERA', 5, 0x010b, zlib.crc32(header[192:]))
    struct.pack_into('>QQQQII', header, 28, 0, 536608768, 131072, 536608768, 0, 512)
    struct.pack_into('>I', header, 188, zlib.crc32(header[:188]))
    return header


class DragonFlyVeraCryptHeaderTests(unittest.TestCase):
    def test_metadata_requires_the_normal_extent_and_both_checksums(self):
        original = header_contents()
        self.assertEqual(decode_header_metadata(original, 'aes'), expected_tcrypt_header('aes') | {'iterations': ITERATIONS})
        for offset in (0, 7, 36, 188, 192):
            header = bytearray(original)
            header[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode_header_metadata(header, 'aes')

    def test_keyfile_pool_preserves_embedded_zero_and_newline(self):
        pool = keyfile_header_credential(bytes(range(32)))
        self.assertEqual(hashlib.sha256(pool).hexdigest(), '2ee1fee008fcd725b546963121d634e1568784b531a1cc10841a76848f323929')
        with self.assertRaises(ValueError):
            keyfile_header_credential(bytes(range(31)))

    def test_xts_decoder_authenticates_all_three_ciphers(self):
        path = ctypes.util.find_library('gcrypt')
        if path is None:
            self.skipTest('libgcrypt is unavailable')
        decoder = HeaderCipher(path)
        library = decoder.library
        library.gcry_cipher_encrypt.argtypes = library.gcry_cipher_decrypt.argtypes
        library.gcry_cipher_encrypt.restype = library.gcry_cipher_decrypt.restype
        salt = b'\x42' * 64
        credential = keyfile_header_credential(bytes(range(32)))
        key = hashlib.pbkdf2_hmac('sha512', credential, salt, ITERATIONS, dklen=64)
        plaintext = bytes(header_contents())
        for cipher, name in CIPHERS.items():
            with self.subTest(cipher=cipher):
                handle = ctypes.c_void_p()
                self.assertEqual(library.gcry_cipher_open(ctypes.byref(handle), library.gcry_cipher_map_name(name), XTS_MODE, 0), 0)
                try:
                    encrypted = ctypes.create_string_buffer(len(plaintext))
                    self.assertEqual(library.gcry_cipher_setkey(handle, key, len(key)), 0)
                    self.assertEqual(library.gcry_cipher_setiv(handle, bytes(16), 16), 0)
                    self.assertEqual(library.gcry_cipher_encrypt(handle, encrypted, len(encrypted), plaintext, len(plaintext)), 0)
                finally:
                    library.gcry_cipher_close(handle)
                packet = salt + encrypted.raw
                profile = decoder.profile(packet, cipher, credential)
                self.assertEqual(profile, expected_tcrypt_header(cipher) | {'iterations': ITERATIONS})
                with self.assertRaises(ValueError):
                    decoder.profile(packet, cipher, b'different fixture credential')
