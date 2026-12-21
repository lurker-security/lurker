"""Read bounded public-key colon records without publishing identities or keys."""

import os
import re
import stat


# Native GnuPG openpgpdefs.h: LibrePGP Kyber and the ML-KEM composites.
# https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/common/openpgpdefs.h
PQ_ALGORITHMS = {8, 35, 36, 37, 38, 39, 40}
ECDH_ALGORITHMS = {18, 25}
LIMIT = 65536


def observe_public_keys(data, *, profile='cv25519'):
    try:
        if not isinstance(data, bytes) or len(data) > LIMIT:
            raise ValueError('public key listing exceeds its bound')
        keys, current = [], None
        for line in data.decode('ascii').splitlines():
            fields = line.split(':')
            if fields[0] in {'sec', 'ssb'}:
                raise ValueError('private key listing is not an admitted public profile')
            if fields[0] in {'pub', 'sub'}:
                if len(fields) < 12 or fields[1] in {'r', 'e', 'd', 'i'} or not fields[3].isdigit():
                    raise ValueError('invalid or unusable public key')
                current = {'kind': fields[0], 'algorithm': int(fields[3]), 'encryption': 'e' in fields[11],
                           'signing': 's' in fields[11]}
                keys.append(current)
            elif fields[0] == 'fpr':
                if (current is None or 'fingerprint' in current or len(fields) < 10
                        or re.fullmatch(r'(?:[0-9A-F]{40}|[0-9A-F]{64})', fields[9]) is None):
                    raise ValueError('ambiguous public key fingerprint')
                current['fingerprint'] = fields[9]
        primary = [key for key in keys if key['kind'] == 'pub']
        recipients = [key for key in keys if key['kind'] == 'sub' and key['encryption']]
        if (len(primary) != 1 or not keys or keys[0] != primary[0]
                or any('fingerprint' not in key for key in keys)
                or len({key['fingerprint'] for key in keys}) != len(keys)):
            raise ValueError('Invalid public key identities')
        if profile == 'pq':
            if not recipients or any(key['algorithm'] not in PQ_ALGORITHMS for key in recipients):
                raise ValueError('Missing PQ encryption key')
        elif primary[0]['algorithm'] not in {22, 27} or primary[0]['encryption']:
            raise ValueError('Expected an Ed25519 primary key')
        elif profile == 'primary':
            if len(keys) != 1 or not primary[0]['signing']:
                raise ValueError('Expected only the primary signing key')
        elif (profile != 'cv25519' or len(keys) != 2 or len(recipients) != 1
              or recipients[0]['algorithm'] not in ECDH_ALGORITHMS):
            raise ValueError('Expected one ECDH encryption key')
        return {'schema': 1, 'valid': True, 'fingerprint': primary[0]['fingerprint'],
                'encryption_subkeys': [{name: key[name] for name in ('algorithm', 'fingerprint')} for key in recipients]}
    except (ValueError, UnicodeError):
        return {'schema': 1, 'valid': False, 'problem': 'invalid-public-recipient-listing'}


def public_key_profile(path, *, profile='cv25519'):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as incoming:
            info = os.fstat(incoming.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or info.st_mode & 0o077 or info.st_size > LIMIT):
                raise ValueError('public recipient listing is not a bounded private file')
            return observe_public_keys(incoming.read(LIMIT + 1), profile=profile)
    except (OSError, ValueError):
        return {'schema': 1, 'valid': False, 'problem': 'public-recipient-listing-unavailable'}
