"""Read bounded OpenPGP symmetric profile fields without exposing packet data."""

import os
import stat


# RFC 9580 sections 3.7, 4.2, 5.3 and 5.13:
# https://www.rfc-editor.org/rfc/rfc9580.html
PREFIX_LIMIT = 4096


def symmetric_key_fields(body):
    """Decode one bounded SKESK body; return public profile fields only."""
    if type(body) is not bytes or len(body) > PREFIX_LIMIT:
        raise ValueError('symmetric key packet exceeds its bound')
    def s2k(body):
        if len(body) < 2 or body[0] not in (0, 1, 3, 4):
            raise ValueError('unsupported S2K shape')
        length = {0: 2, 1: 10, 3: 11, 4: 20}[body[0]]
        if len(body) < length:
            raise ValueError('truncated S2K')
        count = (16 + (body[10] & 15)) << ((body[10] >> 4) + 6) if body[0] == 3 else None
        return length, {'s2k_type': body[0], 'hash': body[1] if body[0] != 4 else None, 'count': count}

    if len(body) < 4:
        raise ValueError('incomplete SKESK')
    version = body[0]
    extra = {}
    if version == 4:
        cipher = body[1]
        used, result = s2k(body[2:])
        wrapped = len(body) - used - 2
    elif version == 5:
        # Native GnuPG LibrePGP SKESKv5: cipher, AEAD, S2K, nonce,
        # encrypted session key, and authentication tag (encrypt.c).
        cipher, aead = body[1:3]
        used, result = s2k(body[3:])
        nonce = {1: 16, 2: 15, 3: 12}.get(aead)
        if nonce is None:
            raise ValueError('invalid v5 SKESK cipher mode')
        wrapped = len(body) - 3 - used - nonce
        if wrapped < 16:
            raise ValueError('incomplete v5 authenticated session key')
        extra['skesk_aead'] = aead
    elif version == 6:
        if len(body) < 5:
            raise ValueError('incomplete v6 SKESK')
        cipher, aead, s2k_length = body[2:5]
        used, result = s2k(body[5:5 + s2k_length])
        iv_length = {1: 16, 2: 15, 3: 12}.get(aead)
        if used != s2k_length or iv_length is None or body[1] != 3 + used + iv_length:
            raise ValueError('invalid v6 SKESK fields')
        wrapped = len(body) - body[1] - 2
        if wrapped < 16:
            raise ValueError('incomplete authenticated session key')
    else:
        raise ValueError('unsupported SKESK version')
    return {'skesk_version': version, 'cipher': cipher, **result, 'wrapped_session_key_bytes': wrapped, **extra}


def observe_symmetric_prefix(stream):
    """Observe SKESK and SEIPD prefixes only; decryption must prove authentication."""
    remaining = PREFIX_LIMIT

    def read(size):
        nonlocal remaining
        if size > remaining:
            raise ValueError('oversized OpenPGP prefix')
        value = stream.read(size)
        remaining -= size
        if len(value) != size:
            raise ValueError('truncated OpenPGP prefix')
        return value

    def number(size):
        return int.from_bytes(read(size), 'big')

    def packet():
        first = number(1)
        if not first & 0x80:
            raise ValueError('invalid OpenPGP packet')
        if not first & 0x40:
            size = first & 3
            if size == 3:
                raise ValueError('indeterminate legacy packet')
            return (first >> 2) & 15, number(1 << size), False
        tag, length = first & 63, number(1)
        if length < 192:
            return tag, length, False
        if length < 224:
            return tag, ((length - 192) << 8) + number(1) + 192, False
        if length < 255:
            return tag, 1 << (length & 31), True
        return tag, number(4), False

    try:
        tag, length, partial = packet()
        if tag != 3 or partial:
            raise ValueError('expected a definite SKESK')
        profile = symmetric_key_fields(read(length))
        version = profile['skesk_version']
        tag, length, partial = packet()
        if tag not in (18, 20) or length < 1 or (partial and length < 512):
            raise ValueError('expected an integrity-protected encrypted packet')
        data_version = number(1)
        if (tag, data_version) != {4: (18, 1), 5: (20, 1), 6: (18, 2)}[version]:
            raise ValueError('incompatible SKESK and SEIPD versions')
        data_profile = {}
        if (tag, data_version) in ((18, 2), (20, 1)):
            if length < 4:
                raise ValueError('incomplete SEIPDv2 parameters')
            data_profile = {'encrypted_data_cipher': number(1), 'encrypted_data_aead': number(1)}
            number(1)  # Chunk size is not a cipher or S2K parameter.
        return {'schema': 1, 'valid': True, **profile, 'encrypted_data_tag': tag, 'encrypted_data_version': data_version, **data_profile}
    except (OSError, ValueError):
        return {'schema': 1, 'valid': False, 'problem': 'malformed-openpgp-symmetric-prefix'}


def symmetric_profile(path):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError('OpenPGP output is not regular')
            return observe_symmetric_prefix(stream)
    except (OSError, ValueError):
        return {'schema': 1, 'valid': False, 'problem': 'openpgp-output-unavailable'}
