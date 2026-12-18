"""Recognize the native VeraCrypt header for the 512 MiB V09 file."""


TCRYPT_CIPHERS = ('aes', 'serpent', 'twofish')
HEADER_FIELDS = {
    b'Version': ('header_version', 5, b'5'),
    b'Flags': ('flags', 0, b'0x0'),
    b'Sector size': ('sector_bytes', 512, b'512 [bytes]'),
    b'MK offset': ('payload_offset_bytes', 131072, b'131072 [bytes]'),
    b'Volume size': ('payload_bytes', 536608768, b'536608768 [bytes]'),
    b'PBKDF2 hash': ('pbkdf2_hash', 'sha512', b'sha512'),
    b'Cipher mode': ('cipher_mode', 'xts-plain64', b'xts-plain64'),
    b'MK bits': ('key_bits', 512, b'512'),
}


def expected_tcrypt_header(cipher):
    if cipher not in TCRYPT_CIPHERS:
        raise ValueError('unknown fixed VeraCrypt cipher')
    return {'format': 'veracrypt', 'cipher': cipher} | {name: value for name, value, _ in HEADER_FIELDS.values()}


def tcrypt_header_profile(transcript):
    """Return only the admitted public metadata fields from one closed header."""
    if len(transcript) > 16 * 1024:
        return None
    lines = bytes(transcript).splitlines()
    marker = b'VERACRYPT header information for '
    starts = [i for i, line in enumerate(lines) if line.startswith(marker) and len(line) > len(marker)]
    if len(starts) != 1:
        return None

    fields = {}
    for line in lines[starts[0] + 1:]:
        name, separator, value = line.partition(b':')
        if not separator or (name not in HEADER_FIELDS and name != b'Cipher chain'):
            continue
        if name in fields:
            return None
        fields[name] = value.strip(b' \t')
    if any(fields.get(label) != raw for label, (_, _, raw) in HEADER_FIELDS.items()):
        return None
    for cipher in TCRYPT_CIPHERS:
        if fields.get(b'Cipher chain') == cipher.encode('ascii'):
            return expected_tcrypt_header(cipher)
    return None


def compact_tcrypt_cipher(transcript):
    """Recognize the short dump only. It cannot establish flags or payload length."""
    if len(transcript) > 16 * 1024:
        return None
    lines = bytes(transcript).splitlines()
    marker = b'VERACRYPT header information for '
    starts = [i for i, line in enumerate(lines) if line.startswith(marker) and len(line) > len(marker)]
    if len(starts) != 1:
        return None
    fields = {}
    for line in lines[starts[0] + 1:]:
        name, separator, value = line.partition(b':')
        if not separator or name in fields:
            return None
        fields[name] = value.strip(b' \t')
    expected = {name: raw for name, (_, _, raw) in HEADER_FIELDS.items()
                if name not in {b'Flags', b'Volume size'}}
    expected.update({b'Driver req.': b'1.b', b'Sector size': b'512', b'MK offset': b'131072'})
    for cipher in TCRYPT_CIPHERS:
        if fields == expected | {b'Cipher chain': cipher.encode('ascii')}:
            return cipher
    return None
