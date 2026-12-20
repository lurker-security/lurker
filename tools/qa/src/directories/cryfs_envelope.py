"""Authenticate the pinned CryFS create metadata without opening a FUSE mount."""

import ctypes as c
import json
import struct

from lurker_lab.common.records import reject_constant, unique_object
from .directory_profile import CRYFS_MAGIC, cryfs_create_profile
from lurker_lab.common.recipes.pkg_inputs import administrator_file


INNER_HEADER = b'cryfs.config.inner;0\0aes-256-gcm\0'
EXPECTED_FIELDS = {'cipher': 'aes-256-gcm', 'filesystem_version': '0.10', 'block_size': 16384}


class CryFSMetadataCrypto:
    def __init__(self, provider):
        path, _ = administrator_file(provider['path'], provider['sha256'])
        library = c.CDLL(path)
        ptr, integer, size = c.c_void_p, c.c_int, c.c_size_t

        def bind(name, result, *arguments):
            function = getattr(library, name)
            function.restype, function.argtypes = result, arguments
            return function

        version = bind('OpenSSL_version', c.c_char_p, integer)(0).decode('ascii').split()
        if version[:2] != ['OpenSSL', provider['version']]:
            raise ValueError('CryFS metadata library version differs from preflight')
        self.scrypt = bind('EVP_PBE_scrypt', integer, ptr, size, ptr, size, *([c.c_uint64] * 4), ptr, size)
        self.aes_gcm = bind('EVP_aes_256_gcm', ptr)
        self.create = bind('EVP_CIPHER_CTX_new', ptr)
        self.free = bind('EVP_CIPHER_CTX_free', None, ptr)
        self.control = bind('EVP_CIPHER_CTX_ctrl', integer, ptr, integer, integer, ptr)
        self.initialize = bind('EVP_DecryptInit_ex', integer, ptr, ptr, ptr, ptr, ptr)
        self.update = bind('EVP_DecryptUpdate', integer, ptr, ptr, c.POINTER(integer), ptr, integer)
        self.finalize = bind('EVP_DecryptFinal_ex', integer, ptr, ptr, c.POINTER(integer))

    def derive(self, password, salt, n, r, p):
        key = c.create_string_buffer(64)
        if not self.scrypt(password, len(password), salt, len(salt), n, r, p, 600 * 1024**2, key, len(key)):
            raise ValueError('Native scrypt could not derive the CryFS metadata keys')
        return key.raw

    def decrypt(self, key, packet):
        # CryFS writes a 16-byte IV, ciphertext, then a 16-byte authentication tag.
        iv, ciphertext, tag = packet[:16], packet[16:-16], packet[-16:]
        context = self.create()
        if not context:
            raise ValueError('Could not initialize the CryFS metadata cipher')
        try:
            output = c.create_string_buffer(len(ciphertext) + 16)
            written, final = c.c_int(), c.c_int()
            if not (self.initialize(context, self.aes_gcm(), None, None, None)
                    and self.control(context, 0x9, len(iv), None)  # EVP_CTRL_AEAD_SET_IVLEN
                    and self.initialize(context, None, None, key, iv)
                    and self.update(context, output, c.byref(written), ciphertext, len(ciphertext))
                    and written.value == len(ciphertext)
                    and self.control(context, 0x11, len(tag), tag)  # EVP_CTRL_AEAD_SET_TAG
                    and self.finalize(context, c.byref(output, written.value), c.byref(final))
                    and final.value == 0):
                raise ValueError('CryFS metadata failed AES-GCM authentication')
            return output.raw[:written.value]
        finally:
            self.free(context)


def remove_padding(packet, expected_size):
    if len(packet) != expected_size:
        raise ValueError('CryFS metadata has the wrong padded size')
    length, = struct.unpack_from('<I', packet)
    if not 0 < length < len(packet) - 4:
        raise ValueError('CryFS metadata has an invalid padding length')
    return packet[4:4 + length]


def authenticated_create_profile(packet, password, crypto):
    profile = cryfs_create_profile(packet)
    # The verified envelope starts with the header and 48-byte scrypt parameters.
    salt = len(CRYFS_MAGIC) + struct.calcsize('<QQII')
    end = salt + profile['salt_bytes']
    key = crypto.derive(password, packet[salt:end], profile['n'], profile['r'], profile['p'])
    inner = remove_padding(crypto.decrypt(key[:32], packet[end:]), 1024)
    if not inner.startswith(INNER_HEADER) or len(inner) != len(INNER_HEADER) + 932:
        raise ValueError('CryFS metadata has the wrong inner format or cipher')
    inner_json = remove_padding(crypto.decrypt(key[32:], inner[len(INNER_HEADER):]), 900)
    try:
        settings = json.loads(inner_json, object_pairs_hook=unique_object, parse_constant=reject_constant)['cryfs']
        block_size = settings['blocksizeBytes']
        if not isinstance(block_size, str) or not block_size.isascii() or not block_size.isdecimal():
            raise ValueError('Invalid block size')
        observed = {'cipher': settings['cipher'], 'filesystem_version': settings['version'],
                    'block_size': int(block_size)}
    except (ValueError, KeyError, TypeError):
        raise ValueError('CryFS metadata fields are invalid') from None
    if observed != EXPECTED_FIELDS:
        raise ValueError('CryFS metadata differs from the required create profile')
    return profile | observed
