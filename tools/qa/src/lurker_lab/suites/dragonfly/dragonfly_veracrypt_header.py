"""Read public metadata from a newly created DragonFly VeraCrypt fixture."""

import ctypes
import hashlib
import struct
import zlib

from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.storage.storage_source_digest import VERACRYPT_FILE_BYTES, VERACRYPT_HEADER_REGION
from lurker_lab.suites.storage.tcrypt_header import expected_tcrypt_header


LIBRARY = '/usr/local/lib/libgcrypt.so.20'
ITERATIONS = 500_000
HEADER_BYTES = 512
SALT_BYTES = 64
XTS_MODE = 13  # GCRY_CIPHER_MODE_XTS
CIPHERS = {'aes': b'AES256', 'serpent': b'SERPENT256', 'twofish': b'TWOFISH'}


def keyfile_header_credential(value):
    """Mix the suite's fixed 32-byte keyfile into the empty password pool."""
    if type(value) is not bytes or len(value) != 32:
        raise ValueError('VeraCrypt header verification requires its original fixture keyfile')
    pool = bytearray(64)
    crc = 0
    for index, value_byte in enumerate(value):
        crc = zlib.crc32(bytes((value_byte,)), crc)
        for offset, byte in enumerate((crc ^ 0xffffffff).to_bytes(4, 'big')):
            position = (index * 4 + offset) % len(pool)
            pool[position] = (pool[position] + byte) % 256
    return bytes(pool)


def decode_header_metadata(contents, cipher):
    """Validate the signature, both CRCs and the normal volume extent."""
    if len(contents) != HEADER_BYTES - SALT_BYTES:
        raise ValueError('VeraCrypt header has an invalid length')
    signature, version, _, key_checksum = struct.unpack_from('>4sHHI', contents)
    hidden, volume, offset, payload, flags, sector = struct.unpack_from('>QQQQII', contents, 28)
    header_checksum, = struct.unpack_from('>I', contents, 188)
    if (signature != b'VERA' or version != 5 or hidden or flags or sector != 512
            or offset != VERACRYPT_HEADER_REGION or volume != payload
            or payload != VERACRYPT_FILE_BYTES - 2 * VERACRYPT_HEADER_REGION
            or header_checksum != zlib.crc32(contents[:188]) or key_checksum != zlib.crc32(contents[192:])):
        raise ValueError('VeraCrypt header does not authenticate as the requested normal fixture')
    return expected_tcrypt_header(cipher) | {'iterations': ITERATIONS}


class HeaderCipher:
    def __init__(self, library):
        self.library = ctypes.CDLL(library)
        signatures = {
            'check_version': ([ctypes.c_char_p], ctypes.c_char_p),
            'cipher_map_name': ([ctypes.c_char_p], ctypes.c_int),
            'cipher_open': ([ctypes.POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.c_int, ctypes.c_uint], ctypes.c_uint),
            'cipher_setkey': ([ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t], ctypes.c_uint),
            'cipher_setiv': ([ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t], ctypes.c_uint),
            'cipher_decrypt': ([ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                ctypes.c_void_p, ctypes.c_size_t], ctypes.c_uint),
            'cipher_close': ([ctypes.c_void_p], None),
        }
        for name, (arguments, result) in signatures.items():
            function = getattr(self.library, 'gcry_' + name)
            function.argtypes, function.restype = arguments, result
        if not self.library.gcry_check_version(b'1.8.0'):
            raise ValueError('Installed libgcrypt lacks the XTS inspection interface')

    def profile(self, packet, cipher, credential):
        if len(packet) != HEADER_BYTES or cipher not in CIPHERS or type(credential) is not bytes or not 0 < len(credential) <= 64:
            raise ValueError('VeraCrypt header verification requires its fixed fixture and credential')
        algorithm = self.library.gcry_cipher_map_name(CIPHERS[cipher])
        handle = ctypes.c_void_p()
        if algorithm <= 0 or self.library.gcry_cipher_open(ctypes.byref(handle), algorithm, XTS_MODE, 0):
            raise ValueError('Installed libgcrypt cannot inspect the requested header cipher')
        decrypted = ctypes.create_string_buffer(HEADER_BYTES - SALT_BYTES)
        try:
            key = hashlib.pbkdf2_hmac('sha512', credential, packet[:SALT_BYTES], ITERATIONS, dklen=64)
            encrypted = packet[SALT_BYTES:]
            if (self.library.gcry_cipher_setkey(handle, key, len(key))
                    or self.library.gcry_cipher_setiv(handle, bytes(16), 16)
                    or self.library.gcry_cipher_decrypt(handle, decrypted, len(decrypted), encrypted, len(encrypted))):
                raise ValueError('Installed libgcrypt refused the bounded VeraCrypt header')
            return decode_header_metadata(decrypted.raw, cipher)
        finally:
            ctypes.memset(decrypted, 0, len(decrypted))
            self.library.gcry_cipher_close(handle)


def native_header_library():
    path, digest = administrator_file(LIBRARY)
    if not path.startswith('/usr/local/lib/libgcrypt.so.20.'):
        raise ValueError('VeraCrypt header verification requires the native libgcrypt library')
    return path, digest


def native_header_profiles(regions, cipher, credential, library, *, library_link=LIBRARY):
    path, digest = library
    if set(regions) != {'primary', 'backup'} or any(len(region) != VERACRYPT_HEADER_REGION for region in regions.values()):
        raise ValueError('VeraCrypt header verification requires both original regions')
    decoder = HeaderCipher(path)
    profiles = {name: decoder.profile(region[:HEADER_BYTES], cipher, credential) for name, region in regions.items()}
    if administrator_file(library_link, digest)[0] != path:
        raise ValueError('Native libgcrypt changed during VeraCrypt verification')
    return {'profiles': profiles, 'library_sha256': digest}
