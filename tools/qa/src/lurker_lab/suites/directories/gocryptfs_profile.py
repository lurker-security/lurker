"""Project the fixed gocryptfs format without reporting salt or wrapped key bytes."""

import base64
import re

from lurker_lab.suites.bundles import load_json


FLAGS = {'HKDF', 'GCMIV128', 'DirIV', 'EMENames', 'LongNames', 'Raw64'}


def base64_length(value):
    if not isinstance(value, str):
        raise ValueError('gocryptfs profile field has a different byte encoding')
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError('gocryptfs profile field has a different byte encoding') from None
    if base64.b64encode(data).decode('ascii') != value:
        raise ValueError('gocryptfs profile field has a different byte encoding')
    return len(data)


def gocryptfs_create_profile(packet):
    # https://github.com/rfjakob/gocryptfs/blob/master/Documentation/MANPAGE.md
    if type(packet) is not bytes or not 0 < len(packet) <= 16384:
        raise ValueError('gocryptfs config exceeds its fixed observation bound')
    try:
        value = load_json(packet)
    except (ValueError, RecursionError):
        raise ValueError('gocryptfs config is not valid bounded JSON') from None
    if (not isinstance(value, dict) or set(value) != {'Creator', 'Version', 'EncryptedKey', 'ScryptObject', 'FeatureFlags'}
            or type(value['Version']) is not int or value['Version'] != 2):
        raise ValueError('gocryptfs config differs from the fixed on-disk format')
    creator, flags, kdf = value['Creator'], value['FeatureFlags'], value['ScryptObject']
    if (not isinstance(creator, str) or re.fullmatch(r'gocryptfs v?2\.7(?:\.\d+)?(?:[-+][A-Za-z0-9._+-]{1,48})?', creator) is None
            or not isinstance(flags, list) or len(flags) != len(FLAGS)
            or any(not isinstance(flag, str) for flag in flags) or set(flags) != FLAGS):
        raise ValueError('gocryptfs config differs from the fixed forward mode features')
    expected = {'N': 65536, 'R': 8, 'P': 1, 'KeyLen': 32}
    if (not isinstance(kdf, dict) or set(kdf) != expected.keys() | {'Salt'}
            or any(type(kdf[key]) is not int or kdf[key] != number for key, number in expected.items())
            or base64_length(kdf['Salt']) != 32 or base64_length(value['EncryptedKey']) != 64):
        raise ValueError('gocryptfs key wrapping parameters differ from the fixed create profile')
    return {'schema': 1, 'format': 'gocryptfs', 'version': value['Version'], 'creator': creator,
            'feature_flags': sorted(flags), 'contents_cipher': 'AES-256-GCM', 'filename_cipher': 'EME',
            'kdf': 'scrypt', 'scrypt_n': kdf['N'], 'scrypt_r': kdf['R'], 'scrypt_p': kdf['P'],
            'scrypt_key_bytes': kdf['KeyLen'], 'scrypt_salt_bytes': 32, 'encrypted_key_bytes': 64}
