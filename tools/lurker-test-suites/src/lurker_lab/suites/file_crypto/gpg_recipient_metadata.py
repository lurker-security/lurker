"""Observe bounded OpenPGP recipient and encrypted-data header fields only."""

import os
import stat

from .gpg_keyring import ECDH_ALGORITHMS, PQ_ALGORITHMS
from .gpg_metadata import symmetric_key_fields


LIMIT = 16384


def observe_recipient_prefix(stream):
    remaining = LIMIT
    def read(size):
        nonlocal remaining
        if size < 0 or size > remaining:
            raise ValueError('recipient prefix exceeds its bound')
        data = stream.read(size)
        remaining -= size
        if len(data) != size:
            raise ValueError('truncated recipient prefix')
        return data
    def number(size):
        return int.from_bytes(read(size), 'big')
    def header():
        first = number(1)
        if not first & 128:
            raise ValueError('invalid packet tag')
        if not first & 64:
            width = first & 3
            if width == 3:
                raise ValueError('indeterminate packet length')
            return (first >> 2) & 15, number(1 << width), False
        tag, length = first & 63, number(1)
        if length < 192:
            return tag, length, False
        if length < 224:
            return tag, ((length - 192) << 8) + number(1) + 192, False
        if length < 255:
            return tag, 1 << (length & 31), True
        return tag, number(4), False
    try:
        recipients, symmetric = [], []
        while True:
            tag, length, partial = header()
            if tag == 3:
                if partial or symmetric:
                    raise ValueError('ambiguous or partial symmetric key packet')
                symmetric.append(symmetric_key_fields(read(length)))
                continue
            if tag != 1:
                break
            if partial or len(recipients) >= 8:
                raise ValueError('unbounded recipient packet selection')
            body = read(length)
            if len(body) < 11:
                raise ValueError('incomplete recipient packet')
            version = body[0]
            if version == 3:
                algorithm = body[9]
            elif version == 6:
                count = body[1]
                if (count not in (0, 21, 33) or len(body) <= 3 + count
                        or (count and body[2] != {21: 4, 33: 6}[count])):
                    raise ValueError('invalid v6 recipient fingerprint')
                algorithm = body[2 + count]
            else:
                raise ValueError('unsupported recipient packet version')
            recipients.append({'version': version, 'algorithm': algorithm})
        if not recipients or tag not in (18, 20) or length < 1 or (partial and length < 512):
            raise ValueError('missing integrity-protected encrypted data')
        version = number(1)
        cipher, aead = None, None
        if (tag, version) in {(18, 2), (20, 1)}:
            if length < 4:
                raise ValueError('incomplete authenticated encrypted header')
            cipher, aead = number(1), number(1)
            number(1)
            if aead not in (1, 2, 3):
                raise ValueError('unsupported authenticated cipher mode')
        elif (tag, version) != (18, 1):
            raise ValueError('unsupported integrity-protected data version')
        if any({4: (18, 1), 5: (20, 1), 6: (18, 2)}[item['skesk_version']] != (tag, version) for item in symmetric):
            raise ValueError('incompatible symmetric key and encrypted data versions')
        return {'schema': 1, 'valid': True, 'recipients': recipients, 'symmetric_keys': symmetric,
                'all_post_quantum': all(item['algorithm'] in PQ_ALGORITHMS for item in recipients),
                'encrypted_data_tag': tag, 'encrypted_data_version': version, 'encrypted_data_cipher': cipher,
                'encrypted_data_aead': aead}
    except (OSError, ValueError):
        return {'schema': 1, 'valid': False, 'problem': 'malformed-openpgp-recipient-prefix'}


def ecdh_recipients(profile, count):
    recipients = profile.get('recipients', [])
    return (profile.get('valid') is True and len(recipients) == count
            and all(item['algorithm'] in ECDH_ALGORITHMS for item in recipients)
            and profile.get('encrypted_data_cipher') in (None, 9))


def recipient_profile(path):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as incoming:
            if not stat.S_ISREG(os.fstat(incoming.fileno()).st_mode):
                raise ValueError('recipient ciphertext is not regular')
            return observe_recipient_prefix(incoming)
    except (OSError, ValueError):
        return {'schema': 1, 'valid': False, 'problem': 'openpgp-recipient-output-unavailable'}
