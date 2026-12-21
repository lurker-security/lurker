"""Observe CMS recipient metadata without publishing key bytes."""

import os
import stat

from .cms_ber import MAX_BYTES, decode, integer, oid


AUTH_ENVELOPE = '1.2.840.113549.1.9.16.1.23'
DATA = '1.2.840.113549.1.7.1'
AES256_GCM = '2.16.840.1.101.3.4.1.46'
AES256_WRAP = '2.16.840.1.101.3.4.1.45'
AES256_CBC = '2.16.840.1.101.3.4.1.42'
PBKDF2 = '1.2.840.113549.1.5.12'
HMAC_SHA1 = '1.2.840.113549.2.7'
PWRI_KEK = '1.2.840.113549.1.9.16.3.9'
RSA_OAEP = '1.2.840.113549.1.1.7'
SHA256 = '2.16.840.1.101.3.4.2.1'
EC_PUBLIC_KEY = '1.2.840.10045.2.1'
KEM_OTHER_RECIPIENT = '1.2.840.113549.1.9.16.13.3'
ML_KEM_768 = '2.16.840.1.101.3.4.4.2'
ML_KEM_1024 = '2.16.840.1.101.3.4.4.3'
HKDF_SHA256 = '1.2.840.113549.1.9.16.3.28'


def children(node, tag, minimum, maximum=None):
    if node.tag != tag or not minimum <= len(node.children) <= (minimum if maximum is None else maximum):
        raise ValueError('unsupported CMS field structure')
    return node.children


def algorithm(node, tag=48):
    fields = children(node, tag, 1, 2)
    return oid(fields[0]), fields[1] if len(fields) == 2 else None


def octets(node, tag=4):
    if node.tag != tag:
        raise ValueError('expected a CMS octet field')
    return len(node.value)


def recipient_identifier(node):
    if node.tag == 128 and 1 <= len(node.value) <= 64:
        return 'subject-key-identifier', len(node.value)
    issuer, serial = children(node, 48, 2)
    # RFC 5280 bounds positive certificate serial numbers to 20 octets.
    if (issuer.tag != 48 or serial.tag != 2 or not 1 <= len(serial.value) <= 20
            or serial.value[0] & 128 or not any(serial.value)):
        raise ValueError('invalid CMS issuer and serial identifier')
    for rdn in issuer.children:
        for attribute in children(rdn, 49, 1, 128):
            pair = children(attribute, 48, 2)
            oid(pair[0])
    return 'issuer-and-serial', node.encoded_bytes


def profiled_algorithm(node):
    name, params = algorithm(node)
    form = 'absent' if params is None else 'null' if params.tag == 5 and not params.value else 'present'
    return name, form


def kem_recipient(node):
    outer = children(node, 164, 2)
    if oid(outer[0]) != KEM_OTHER_RECIPIENT:
        raise ValueError('unsupported CMS other recipient')
    fields = children(outer[1], 48, 8, 9)
    if integer(fields[0]) != 0:
        raise ValueError('unsupported CMS KEM recipient version')
    kind, identifier_bytes = recipient_identifier(fields[1])
    kem, kem_params = profiled_algorithm(fields[2])
    kdf, kdf_params = profiled_algorithm(fields[4])
    kek_bytes, ukm_bytes = integer(fields[5]), None
    tail = list(fields[6:])
    if len(tail) == 3:
        ukm_bytes = octets(children(tail.pop(0), 160, 1)[0])
    wrap, wrap_params = profiled_algorithm(tail[0])
    encapsulation_bytes, wrapped_bytes = octets(fields[3]), octets(tail[1])
    if not 1 <= kek_bytes <= 65535 or encapsulation_bytes == 0 or wrapped_bytes == 0:
        raise ValueError('invalid CMS KEM key lengths')
    return {'kind': 'kem', 'identifier_kind': kind, 'identifier_bytes': identifier_bytes,
            'kem_algorithm': kem, 'kem_parameters': kem_params, 'encapsulation_bytes': encapsulation_bytes,
            'kdf': kdf, 'kdf_parameters': kdf_params, 'kek_bytes': kek_bytes, 'ukm_bytes': ukm_bytes,
            'wrap_algorithm': wrap, 'wrap_parameters': wrap_params, 'wrapped_key_bytes': wrapped_bytes}


def rsa_recipient(node):
    version, identifier, transport, wrapped = children(node, 48, 4)
    kind, size = recipient_identifier(identifier)
    name, parameters = algorithm(transport)
    if integer(version) != 0 or kind != 'issuer-and-serial' or name != RSA_OAEP or parameters is None:
        raise ValueError('Expected an RSA-OAEP certificate recipient')
    fields = children(parameters, 48, 1, 3)
    if [field.tag for field in fields] not in ([160], [160, 161], [160, 162], [160, 161, 162]):
        raise ValueError('Missing or ambiguous RSA-OAEP hash')
    digest, _ = algorithm(children(fields[0], 160, 1)[0])
    return {'kind': 'rsa', 'identifier_bytes': size, 'wrap_algorithm': name, 'hash': digest,
            'wrapped_key_bytes': octets(wrapped)}


def ecdh_recipient(node):
    fields = children(node, 161, 4, 5)
    originator = children(children(fields[1], 160, 1)[0], 161, 2)
    name, _ = algorithm(originator[0])
    if integer(fields[0]) != 3 or name != EC_PUBLIC_KEY or originator[1].tag != 3 or len(originator[1].value) < 2:
        raise ValueError('Expected a CMS EC originator key')
    if len(fields) == 5:
        octets(children(fields[2], 161, 1)[0])
    agreement, parameters = algorithm(fields[-2])
    if parameters is None:
        raise ValueError('Missing CMS key wrap algorithm')
    wrap, _ = algorithm(parameters)
    identifier, wrapped = children(children(fields[-1], 48, 1)[0], 48, 2)
    kind, size = recipient_identifier(identifier)
    if kind != 'issuer-and-serial':
        raise ValueError('Expected an EC certificate recipient')
    return {'kind': 'ecdh', 'identifier_bytes': size, 'agreement': agreement,
            'wrap_algorithm': wrap, 'wrapped_key_bytes': octets(wrapped)}


def recipient(node):
    if node.tag == 48:
        return rsa_recipient(node)
    if node.tag == 161:
        return ecdh_recipient(node)
    if node.tag == 164:
        return kem_recipient(node)
    fields = children(node, node.tag, 4)
    wrap, parameters = algorithm(fields[2])
    encrypted_bytes = octets(fields[3])
    if node.tag == 162 and integer(fields[0]) == 4:
        identifier = children(fields[1], 48, 1, 3)
        return {'kind': 'key', 'wrap_algorithm': wrap, 'identifier_bytes': octets(identifier[0]),
                'wrapped_key_bytes': encrypted_bytes}
    if node.tag != 163 or integer(fields[0]) != 0:
        raise ValueError('unsupported CMS shared recipient')
    kdf, params = algorithm(fields[1], tag=160)
    if kdf != PBKDF2 or wrap != PWRI_KEK or params is None or parameters is None:
        raise ValueError('unsupported CMS password derivation')
    derivation = children(params, 48, 2, 4)
    salt_bytes, iterations = octets(derivation[0]), integer(derivation[1])
    trailing = list(derivation[2:])
    key_bytes = integer(trailing.pop(0)) if trailing and trailing[0].tag == 2 else None
    prf = algorithm(trailing.pop(0))[0] if trailing else HMAC_SHA1
    if trailing:
        raise ValueError('ambiguous CMS password derivation')
    cipher, iv = algorithm(parameters)
    if iv is None:
        raise ValueError('missing CMS password wrapping IV')
    return {'kind': 'password', 'wrap_algorithm': wrap, 'wrap_cipher': cipher, 'wrap_iv_bytes': octets(iv),
            'kdf': kdf, 'salt_bytes': salt_bytes, 'iterations': iterations, 'prf': prf, 'derived_key_bytes': key_bytes,
            'wrapped_key_bytes': encrypted_bytes}


def encrypted_octets(node, *, outer=True):
    if node.tag == (128 if outer else 4):
        return len(node.value)
    if node.tag != (160 if outer else 36):
        raise ValueError('invalid CMS encrypted octet stream')
    return sum(encrypted_octets(child, outer=False) for child in node.children)


def observe_envelope(data):
    try:
        content = children(decode(data), 48, 2)
        if oid(content[0]) != AUTH_ENVELOPE:
            raise ValueError('expected authenticated CMS envelope')
        explicit = children(content[1], 160, 1)
        # Current file recipes have no originator or attribute fields. Reject
        # other shapes rather than treating their positions as equivalent.
        envelope = children(explicit[0], 48, 4)
        if integer(envelope[0]) != 0:
            raise ValueError('unsupported authenticated CMS version')
        recipients = children(envelope[1], 49, 1, 8)
        if envelope[1].encoded_bytes > 65536:
            raise ValueError('CMS recipient metadata exceeds its bound')
        encrypted = children(envelope[2], 48, 3)
        cipher, params = algorithm(encrypted[1])
        if params is None:
            raise ValueError('missing CMS authenticated cipher parameters')
        parameters = children(params, 48, 1, 2)
        nonce_bytes = octets(parameters[0])
        icv = integer(parameters[1]) if len(parameters) == 2 else 12
        mac_bytes = octets(envelope[3])
        if not 12 <= icv <= 16 or mac_bytes != icv or not 1 <= nonce_bytes <= 64:
            raise ValueError('inconsistent CMS authentication parameters')
        return {'schema': 1, 'valid': True, 'content_type': AUTH_ENVELOPE, 'encrypted_content_type': oid(encrypted[0]),
                'cipher': cipher, 'nonce_bytes': nonce_bytes, 'tag_bytes': mac_bytes,
                'encrypted_bytes': encrypted_octets(encrypted[2]), 'recipients': [recipient(node) for node in recipients]}
    except (OSError, ValueError, IndexError):
        return {'schema': 1, 'valid': False, 'problem': 'malformed-or-unsupported-cms-envelope'}


def envelope_profile(path):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as incoming:
            info = os.fstat(incoming.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                raise ValueError('CMS envelope is not a bounded regular file')
            return observe_envelope(incoming.read(MAX_BYTES + 1))
    except (OSError, ValueError):
        return {'schema': 1, 'valid': False, 'problem': 'cms-output-unavailable'}
