"""Read the stored Cryptomator format and wrapping parameters without key bytes."""

import base64
import re
import uuid

from lurker_lab.suites.bundles import load_json


def jwt_segment(value):
    if re.fullmatch(rb'[A-Za-z0-9_-]+', value) is None:
        raise ValueError('Cryptomator config uses an invalid JWT segment')
    decoded = base64.b64decode(value + b'=' * (-len(value) % 4), altchars=b'-_', validate=True)
    if base64.urlsafe_b64encode(decoded).rstrip(b'=') != value:
        raise ValueError('Cryptomator config uses a noncanonical JWT segment')
    return decoded


def cryptomator_create_profile(config, wrapped):
    # https://docs.cryptomator.org/security/architecture/
    # https://github.com/cryptomator/cryptolib/blob/2.2.0/src/main/java/org/cryptomator/cryptolib/common/MasterkeyFileAccess.java
    if any(type(packet) is not bytes or not 0 < len(packet) <= 16384 for packet in (config, wrapped)):
        raise ValueError('Cryptomator config exceeds its fixed observation bound')
    try:
        header, claims, signature = map(jwt_segment, config.split(b'.'))
        header, claims, keys = load_json(header), load_json(claims), load_json(wrapped)
    except (ValueError, RecursionError):
        raise ValueError('Cryptomator config is not valid bounded metadata') from None
    if header != {'typ': 'JWT', 'alg': 'HS256', 'kid': 'masterkeyfile:masterkey.cryptomator'} or len(signature) != 32:
        raise ValueError('Cryptomator config has a different key reference or signature format')
    if (not isinstance(claims, dict) or set(claims) != {'format', 'cipherCombo', 'shorteningThreshold', 'jti'}
            or claims['format'] != 8 or type(claims['format']) is not int or claims['cipherCombo'] != 'SIV_GCM'
            or claims['shorteningThreshold'] != 220 or type(claims['shorteningThreshold']) is not int
            or not isinstance(claims['jti'], str)):
        raise ValueError('Cryptomator config differs from the fixed format or cipher suite')
    try:
        vault_id = uuid.UUID(claims['jti'])
    except ValueError:
        raise ValueError('Cryptomator config has no valid vault ID') from None
    if str(vault_id) != claims['jti'] or vault_id.version != 4:
        raise ValueError('Cryptomator config has no canonical random vault ID')
    parameters = {'version': 999, 'scryptCostParam': 32768, 'scryptBlockSize': 8}
    lengths = {'scryptSalt': 8, 'primaryMasterKey': 40, 'hmacMasterKey': 40, 'versionMac': 32}
    if (not isinstance(keys, dict) or keys.keys() != parameters.keys() | lengths.keys()
            or any(type(keys[key]) is not int or keys[key] != value for key, value in parameters.items())):
        raise ValueError('Cryptomator key wrapping parameters differ from the installed native profile')
    try:
        for name, size in lengths.items():
            if not isinstance(keys[name], str) or len(base64.b64decode(keys[name], validate=True)) != size:
                raise ValueError('invalid encoded key field')
    except ValueError:
        raise ValueError('Cryptomator wrapped fields have different encoded lengths') from None
    return {'schema': 1, 'format': 'cryptomator', 'version': 8, 'cipher_combo': 'SIV_GCM',
            'contents_cipher': 'AES-GCM', 'filename_cipher': 'AES-SIV', 'shortening_threshold': 220,
            'key_source': 'local-masterkey-file', 'signature_format': 'HS256', 'signature_observation': 'encoding-only',
            'kdf': 'scrypt', 'scrypt_n': keys['scryptCostParam'], 'scrypt_r': keys['scryptBlockSize'],
            'salt_bytes': 8, 'wrapped_key_bytes': 40, 'legacy_metadata_version': keys['version']}
