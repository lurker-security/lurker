"""Isolated reference operations through a pinned native OpenSSL CMS API."""

import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

from lurker_lab.common.records import atomic_json, reject_constant, sha256_file, unique_object
from .cms_ber import MAX_BYTES
from lurker_lab.suites.schema import digest, fields, schema


class NativeCMS:
    def __init__(self, path, expected_sha256, expected_version):
        path = Path(path)
        if os.geteuid() == 0 or not path.is_absolute() or path.resolve() != path or sha256_file(path) != digest(expected_sha256):
            raise ValueError('native CMS reference library differs from its frozen input')
        self.library = c.CDLL(str(path))
        pointer, integer, size, unsigned = c.c_void_p, c.c_int, c.c_size_t, c.c_uint
        def bind(name, result, *arguments):
            function = getattr(self.library, name)
            function.restype, function.argtypes = result, list(arguments)
            return function
        version = bind('OpenSSL_version', c.c_char_p, integer)(0).decode('ascii').split()
        if len(version) < 2 or version[0] != 'OpenSSL' or version[1] != expected_version:
            raise ValueError('native CMS reference version differs from the selected executable')
        self.identity = {'path': str(path), 'sha256': expected_sha256, 'version': version[1]}
        self.bio_new = bind('BIO_new', pointer, pointer)
        self.bio_mem = bind('BIO_s_mem', pointer)
        self.bio_input = bind('BIO_new_mem_buf', pointer, pointer, integer)
        self.bio_pending = bind('BIO_ctrl_pending', size, pointer)
        self.bio_read = bind('BIO_read', integer, pointer, pointer, integer)
        self.bio_free = bind('BIO_free_all', None, pointer)
        self.cms_new = bind('CMS_encrypt', pointer, pointer, pointer, pointer, unsigned)
        self.add_certificate = bind('CMS_add1_recipient_cert', pointer, pointer, pointer, unsigned)
        self.certificate_key = bind('X509_get0_pubkey', pointer, pointer)
        self.key_type = bind('EVP_PKEY_is_a', integer, pointer, c.c_char_p)
        self.key_context = bind('CMS_RecipientInfo_get0_pkey_ctx', pointer, pointer)
        self.key_option = bind('EVP_PKEY_CTX_ctrl_str', integer, pointer, c.c_char_p, c.c_char_p)
        self.add_key = bind('CMS_add0_recipient_key', pointer, pointer, integer, pointer, size, pointer, size, pointer, pointer, pointer)
        self.add_password = bind('CMS_add0_recipient_password', pointer, pointer, integer, integer, integer, pointer, c.c_ssize_t, pointer)
        self.cms_write = bind('i2d_CMS_bio_stream', integer, pointer, pointer, pointer, integer)
        self.cms_read = bind('d2i_CMS_bio', pointer, pointer, pointer)
        self.select_key = bind('CMS_decrypt_set1_key', integer, pointer, pointer, size, pointer, size)
        self.select_password = bind('CMS_decrypt_set1_password', integer, pointer, pointer, c.c_ssize_t)
        self.cms_decrypt = bind('CMS_decrypt', integer, pointer, pointer, pointer, pointer, pointer, unsigned)
        self.cms_free = bind('CMS_ContentInfo_free', None, pointer)
        self.aes_gcm = bind('EVP_aes_256_gcm', pointer)
        self.aes_cbc = bind('EVP_aes_256_cbc', pointer)
        self.allocate = bind('CRYPTO_malloc', pointer, size, c.c_char_p, integer)
        self.clear_free = bind('CRYPTO_clear_free', None, pointer, size, c.c_char_p, integer)
        self.clear_errors = bind('ERR_clear_error', None)
        self.read_private_key = bind('PEM_read_bio_PrivateKey', pointer, pointer, pointer, pointer, pointer)
        self.read_certificate = bind('PEM_read_bio_X509', pointer, pointer, pointer, pointer, pointer)
        self.key_free = bind('EVP_PKEY_free', None, pointer)
        self.certificate_free = bind('X509_free', None, pointer)
        self.bios, self.envelopes, self.buffers, self.allocations = [], [], [], []
        self.keys, self.certificates = [], []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for value in reversed(self.envelopes):
            self.cms_free(value)
        for value in reversed(self.keys):
            self.key_free(value)
        for value in reversed(self.certificates):
            self.certificate_free(value)
        for value in reversed(self.bios):
            self.bio_free(value)
        for value, size in self.allocations:
            self.clear_free(value, size, None, 0)
        self.envelopes.clear()
        self.bios.clear()
        self.allocations.clear()
        self.buffers.clear()
        self.keys.clear()
        self.certificates.clear()

    @staticmethod
    def required(value):
        if not value:
            raise ValueError('native CMS reference operation failed')
        return value

    def input(self, data):
        buffer = c.create_string_buffer(data)
        self.buffers.append(buffer)
        value = self.required(self.bio_input(buffer, len(data)))
        self.bios.append(value)
        return value

    def output(self):
        value = self.required(self.bio_new(self.bio_mem()))
        self.bios.append(value)
        return value

    def result(self, bio):
        length = self.bio_pending(bio)
        if not 0 < length <= MAX_BYTES:
            raise ValueError('native CMS reference output exceeds its bound')
        buffer = c.create_string_buffer(length)
        if self.bio_read(bio, buffer, length) != length:
            raise ValueError('native CMS reference output is incomplete')
        return buffer.raw

    def owned_bytes(self, data):
        pointer = self.required(self.allocate(len(data), None, 0))
        self.allocations.append((pointer, len(data)))
        c.memmove(pointer, data, len(data))
        return pointer

    @staticmethod
    def validate(data, mode, secret):
        if (type(data) is not bytes or not 0 < len(data) <= MAX_BYTES - 65536 or type(secret) is not bytes
                or mode not in {'key', 'passphrase'} or (mode == 'key' and len(secret) != 32)
                or (mode == 'passphrase' and not 16 <= len(secret) <= 256)):
            raise ValueError('native CMS reference requires bounded private inputs')

    def encrypt(self, data, mode, secret):
        self.validate(data, mode, secret)
        return self.encrypt_envelope(data, **{mode: secret})

    @staticmethod
    def validate_envelope(data, certificates, key, passphrase):
        if (type(data) is not bytes or not 0 < len(data) <= MAX_BYTES - 65536
                or type(certificates) not in {tuple, list}
                or not 1 <= len(certificates) + (key is not None) + (passphrase is not None) <= 8
                or any(type(value) is not bytes or not 0 < len(value) <= 65536 for value in certificates)):
            raise ValueError('native CMS envelope requires bounded recipient inputs')
        for mode, secret in (('key', key), ('passphrase', passphrase)):
            if secret is not None:
                NativeCMS.validate(data, mode, secret)

    def read_pem(self, reader, data, owned):
        password_callback = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_int, c.c_int, c.c_void_p)(lambda *_: -1)
        value = self.required(reader(self.input(data), None, c.cast(password_callback, c.c_void_p), None))
        owned.append(value)
        return value

    def add_recipient(self, envelope, certificate):
        key = self.required(self.certificate_key(certificate))
        rsa = self.key_type(key, b'RSA') == 1
        # CMS_KEY_PARAM gives the caller the RSA recipient context.
        recipient = self.required(self.add_certificate(envelope, certificate, 0x40000 if rsa else 0))
        if rsa:
            context = self.required(self.key_context(recipient))
            for name, value in ((b'rsa_padding_mode', b'oaep'), (b'rsa_oaep_md', b'sha256')):
                if self.key_option(context, name, value) <= 0:
                    raise ValueError('Cannot select RSA-OAEP with SHA-256 for the CMS fixture')

    def encrypt_envelope(self, data, *, certificates=(), key=None, passphrase=None):
        self.validate_envelope(data, certificates, key, passphrase)
        self.clear_errors()
        flags = 0x80 | 0x1000
        envelope = self.required(self.cms_new(None, None, self.aes_gcm(), flags | 0x4000))
        self.envelopes.append(envelope)
        for encoded in certificates:
            certificate = self.read_pem(self.read_certificate, encoded, self.certificates)
            self.add_recipient(envelope, certificate)
        for mode, secret in (('key', key), ('passphrase', passphrase)):
            if secret is not None:
                self.add_shared(envelope, mode, secret)
        output = self.output()
        self.required(self.cms_write(output, envelope, self.input(data), flags))
        return self.result(output)

    def add_shared(self, envelope, mode, secret):
        credential = self.owned_bytes(secret)
        if mode == 'key':
            identifier = self.owned_bytes(b'\x01')
            self.required(self.add_key(envelope, 0, credential, len(secret), identifier, 1, None, None, None))
            self.allocations.remove((identifier, 1))
        else:
            self.required(self.add_password(envelope, 1400000, 0, 0, credential, len(secret), self.aes_cbc()))
        self.allocations.remove((credential, len(secret)))

    def decrypt(self, encoded, mode, secret):
        self.validate(encoded, mode, secret)
        self.clear_errors()
        envelope = self.required(self.cms_read(self.input(encoded), None))
        self.envelopes.append(envelope)
        credential = c.create_string_buffer(secret)
        self.buffers.append(credential)
        if mode == 'key':
            self.required(self.select_key(envelope, credential, len(secret), None, 0))
        else:
            self.required(self.select_password(envelope, credential, len(secret)))
        output = self.output()
        self.required(self.cms_decrypt(envelope, None, None, None, output, 0x80))
        return self.result(output)

    def decrypt_recipient(self, encoded, private_key, certificate):
        if (type(encoded) is not bytes or not 0 < len(encoded) <= MAX_BYTES - 65536
                or any(type(value) is not bytes or not 0 < len(value) <= 65536 for value in (private_key, certificate))):
            raise ValueError('native CMS recipient reference requires bounded private inputs')
        self.clear_errors()
        key = self.read_pem(self.read_private_key, private_key, self.keys)
        cert = self.read_pem(self.read_certificate, certificate, self.certificates)
        envelope = self.required(self.cms_read(self.input(encoded), None))
        self.envelopes.append(envelope)
        output = self.output()
        self.required(self.cms_decrypt(envelope, key, cert, None, output, 0x80))
        return self.result(output)


def private_bytes(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as incoming:
        info = os.fstat(incoming.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_mode & 0o077 or not 0 < info.st_size <= limit):
            raise ValueError('CMS reference input is not a bounded private regular file')
        data = incoming.read(limit + 1)
        if len(data) > limit:
            raise ValueError('CMS reference input grew beyond its bound')
        return data


def run(request_path):
    raw = private_bytes(request_path, 65536)
    request_digest = hashlib.sha256(raw).hexdigest()
    request = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    recipient = isinstance(request, dict) and request.get('mode') == 'recipient'
    fields(request, 'schema library action mode credential input output observation' + (' certificate' if recipient else ''))
    schema(request['schema'])
    fields(request['library'], 'path sha256 version')
    if (request['action'] not in {'encrypt', 'decrypt'} or request['mode'] not in {'key', 'passphrase', 'recipient'}
            or (recipient and request['action'] != 'decrypt')):
        raise ValueError('unsupported CMS reference action')
    secret = private_bytes(request['credential'], 65536 if recipient else 512)
    certificate = private_bytes(request['certificate'], 65536) if recipient else None
    if request['mode'] == 'passphrase' and secret.endswith(b'\n'):
        secret = secret[:-1]
    data = private_bytes(request['input'], MAX_BYTES - 65536)
    os.environ['OPENSSL_CONF'] = '/dev/null'
    for name in ('OPENSSL_MODULES', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_LIBRARY_PATH'):
        os.environ.pop(name, None)
    with NativeCMS(request['library']['path'], request['library']['sha256'], request['library']['version']) as native:
        result = native.decrypt_recipient(data, secret, certificate) if recipient else getattr(native, request['action'])(data, request['mode'], secret)
        if sha256_file(request_path) != request_digest or sha256_file(native.identity['path']) != native.identity['sha256']:
            raise ValueError('CMS reference inputs changed during the native operation')
        descriptor = os.open(request['output'], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as output:
            output.write(result)
            output.flush()
            os.fsync(output.fileno())
        observation = {'schema': 1, 'request_sha256': request_digest, 'library': native.identity,
                       'action': request['action'], 'mode': request['mode'], 'input_bytes': len(data), 'output_bytes': len(result),
                       'output_sha256': hashlib.sha256(result).hexdigest()}
        atomic_json(request['observation'], observation)
        return observation


def main(argv=None):
    try:
        run((sys.argv[1:] if argv is None else argv)[0])
    except (OSError, ValueError, AttributeError, IndexError):
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
