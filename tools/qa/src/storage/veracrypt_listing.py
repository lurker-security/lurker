"""Read native VeraCrypt sessions and selected public encryption fields."""

from pathlib import PurePosixPath


PROFILE_FIELDS = {'Type': 'type', 'Encryption Algorithm': 'cipher', 'Primary Key Size': 'primary-key-size',
                  'Secondary Key Size (XTS Mode)': 'xts-key-size', 'Block Size': 'block-size',
                  'Mode of Operation': 'mode', 'KDF': 'kdf', 'Volume Format Version': 'format-version',
                  'Embedded Backup Header': 'backup-header'}
VERACRYPT_CIPHERS = {'aes': 'AES', 'serpent': 'Serpent', 'twofish': 'Twofish'}
VERACRYPT_CREDENTIALS = ('passphrase', 'keyfile')


def expected_veracrypt_profile(cipher):
    return {'type': 'Normal', 'cipher': VERACRYPT_CIPHERS[cipher], 'primary-key-size': '256 bits', 'xts-key-size': '256 bits',
            'block-size': '128 bits', 'mode': 'XTS', 'kdf': 'HMAC-SHA-512', 'format-version': '2', 'backup-header': 'Yes'}


def veracrypt_listing(exit_value, output, *, profile_source=None, allow_empty_mount=False, include_auxiliary=False):
    if type(exit_value) is not int or type(output) is not bytes or len(output) > 1024**2 or b'\0' in output:
        raise ValueError('VeraCrypt inventory must be one bounded native result')
    if exit_value == 1 and output.strip() == b'Error: No volumes mounted.':
        return []
    if exit_value != 0:
        raise ValueError('VeraCrypt inventory did not complete')
    rows = []
    fields = {'Volume': 'source', 'Virtual Device': 'device', 'Mount Directory': 'mount', 'Read-Only': 'read_only'}
    if include_auxiliary:
        fields['Lurker Auxiliary Directory'] = 'auxiliary'
    for line in output.decode('utf-8', 'strict').splitlines():
        name, _, value = line.partition(': ')
        if name == 'Volume':
            rows.append({})
        if profile_source is not None and rows and rows[-1].get('source') == profile_source and name in PROFILE_FIELDS:
            public = rows[-1].setdefault('profile', {})
            field = PROFILE_FIELDS[name]
            if field in public or not value or any(ord(char) < 32 for char in value):
                raise ValueError('VeraCrypt profile contains an incomplete or repeated native field')
            public[field] = value
        if name not in fields:
            continue
        if name == 'Mount Directory' and allow_empty_mount and not value:
            continue
        key = fields[name]
        if not rows or key in rows[-1] or not value or any(ord(char) < 32 for char in value):
            raise ValueError('VeraCrypt inventory contains an incomplete or repeated native field')
        rows[-1][key] = value
    if output.strip() and not rows:
        raise ValueError('VeraCrypt inventory does not identify any session')
    names = set()
    for row in rows:
        source = row['source']
        path = PurePosixPath(source)
        if not path.is_absolute() or '..' in path.parts or str(path) != source or source in names:
            raise ValueError('VeraCrypt inventory contains an unknown or repeated source')
        names.add(source)
    return sorted(rows, key=lambda row: row['source'])
