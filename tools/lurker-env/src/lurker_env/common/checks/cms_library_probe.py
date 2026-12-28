"""Check the selected native libcrypto CMS API in a separate user process."""

import ctypes as c
import json
import secrets
import sys
from pathlib import Path

from lurker_env.common.records import sha256_file

from .age_probe import PAYLOAD


def exercise(path, expected_version):
    library = c.CDLL(str(path))

    def bind(name, result, *arguments):
        function = getattr(library, name)
        function.restype, function.argtypes = result, list(arguments)
        return function

    pointer, integer, size = c.c_void_p, c.c_int, c.c_size_t
    version = bind("OpenSSL_version", c.c_char_p, integer)(0).decode()
    if version.split()[0] != "OpenSSL" or version.split()[1] != expected_version:
        raise ValueError("native libcrypto version differs from the selected OpenSSL executable")
    bio_new = bind("BIO_new", pointer, pointer)
    bio_mem = bind("BIO_s_mem", pointer)
    bio_input = bind("BIO_new_mem_buf", pointer, pointer, integer)
    bio_pending = bind("BIO_ctrl_pending", size, pointer)
    bio_read = bind("BIO_read", integer, pointer, pointer, integer)
    bio_free = bind("BIO_free_all", None, pointer)
    cms_new = bind("CMS_encrypt", pointer, pointer, pointer, pointer, c.c_uint)
    cms_add_key = bind("CMS_add0_recipient_key", pointer, pointer, integer, pointer, size, pointer, size, pointer, pointer, pointer)
    cms_add_password = bind("CMS_add0_recipient_password", pointer, pointer, integer, integer, integer, pointer, c.c_ssize_t, pointer)
    cms_write = bind("i2d_CMS_bio_stream", integer, pointer, pointer, pointer, integer)
    cms_read = bind("d2i_CMS_bio", pointer, pointer, pointer)
    cms_key = bind("CMS_decrypt_set1_key", integer, pointer, pointer, size, pointer, size)
    cms_password = bind("CMS_decrypt_set1_password", integer, pointer, pointer, c.c_ssize_t)
    cms_decrypt = bind("CMS_decrypt", integer, pointer, pointer, pointer, pointer, pointer, c.c_uint)
    cms_free = bind("CMS_ContentInfo_free", None, pointer)
    cipher = bind("EVP_aes_256_gcm", pointer)()
    wrap_cipher = bind("EVP_aes_256_cbc", pointer)()
    allocate = bind("CRYPTO_malloc", pointer, size, c.c_char_p, integer)
    bios, envelopes, buffers = [], [], []

    def required(value):
        if not value:
            raise ValueError("native libcrypto CMS operation failed")
        return value

    def input_bio(data):
        buffer = c.create_string_buffer(data)
        buffers.append(buffer)
        value = required(bio_input(buffer, len(data)))
        bios.append(value)
        return value

    def output_bio():
        value = required(bio_new(bio_mem()))
        bios.append(value)
        return value

    def read_bio(value):
        length = bio_pending(value)
        if not 0 < length <= 1024**2:
            raise ValueError("native CMS probe output has an invalid length")
        buffer = c.create_string_buffer(length)
        if bio_read(value, buffer, length) != length:
            raise ValueError("native CMS probe output was truncated")
        return buffer.raw

    def round_trip(mode):
        secret = secrets.token_bytes(32) if mode == "key" else secrets.token_urlsafe(32).encode()
        flags = 0x80 | 0x1000
        envelope = required(cms_new(None, None, cipher, flags | 0x4000))
        envelopes.append(envelope)
        allocated_secret = required(allocate(len(secret), None, 0))
        c.memmove(allocated_secret, secret, len(secret))
        if mode == "key":
            identifier = required(allocate(1, None, 0))
            c.memmove(identifier, b"\x01", 1)
            required(cms_add_key(envelope, 0, allocated_secret, len(secret), identifier, 1, None, None, None))
        else:
            required(cms_add_password(envelope, 1400000, 0, 0, allocated_secret, len(secret), wrap_cipher))
        encrypted = output_bio()
        required(cms_write(encrypted, envelope, input_bio(PAYLOAD), flags))
        encoded = read_bio(encrypted)
        if bytes.fromhex("060960864801650304012e") not in encoded:
            raise ValueError("CMS probe envelope did not select AES-256-GCM")
        parsed = required(cms_read(input_bio(encoded), None))
        envelopes.append(parsed)
        secret_buffer = c.create_string_buffer(secret)
        if mode == "key":
            required(cms_key(parsed, secret_buffer, len(secret), None, 0))
        else:
            required(cms_password(parsed, secret_buffer, len(secret)))
        restored = output_bio()
        required(cms_decrypt(parsed, None, None, None, restored, 0x80))
        if read_bio(restored) != PAYLOAD:
            raise ValueError("CMS probe restored different bytes")

    try:
        round_trip("key")
        round_trip("passphrase")
        return {"path": str(Path(path).resolve()), "sha256": sha256_file(path), "version": version.split()[1],
                "round_trip": True, "aes_256_gcm": True, "key_round_trip": True, "passphrase_round_trip": True}
    finally:
        for value in reversed(envelopes):
            cms_free(value)
        for value in reversed(bios):
            bio_free(value)


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    try:
        print(json.dumps(exercise(Path(arguments[0]), arguments[1]), sort_keys=True))
    except (OSError, ValueError, AttributeError) as error:
        print(json.dumps({"ready": False, "reason": str(error)}, sort_keys=True))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
