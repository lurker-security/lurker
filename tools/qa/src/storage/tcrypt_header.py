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


HEADER_CHECKS = {name for name, _, _ in HEADER_FIELDS.values()} | {'banner', 'cipher', 'unique'}


def tcrypt_header_profile(transcript, *, checks=None):
    """Return only the admitted public metadata fields from one closed header."""
    if checks is None:
        checks = {}
    checks.update(dict.fromkeys(HEADER_CHECKS, False))
    if len(transcript) > 16 * 1024:
        return None
    lines = bytes(transcript).splitlines()
    marker = b'VERACRYPT header information for '
    starts = [i for i, line in enumerate(lines) if line.startswith(marker) and len(line) > len(marker)]
    if len(starts) != 1:
        return None

    checks['banner'] = True
    fields = {}
    for line in lines[starts[0] + 1:]:
        name, separator, value = line.partition(b':')
        name = name.strip(b' \t')
        if not separator or (name not in HEADER_FIELDS and name != b'Cipher chain'):
            continue
        if name in fields:
            return None
        fields[name] = value.strip(b' \t')
    checks['unique'] = True
    checks.update({name: fields.get(label) == raw for label, (name, _, raw) in HEADER_FIELDS.items()})
    checks['cipher'] = any(fields.get(b'Cipher chain') == cipher.encode('ascii') for cipher in TCRYPT_CIPHERS)
    if not all(checks.values()):
        return None
    for cipher in TCRYPT_CIPHERS:
        if fields.get(b'Cipher chain') == cipher.encode('ascii'):
            return expected_tcrypt_header(cipher)
    return None
