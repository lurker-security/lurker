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


# cryptsetup 2.7 uses bare size numbers and omits Flags and Volume size.
COMPACT = {key: (name, value, raw.removesuffix(b' [bytes]'))
           for key, (name, value, raw) in HEADER_FIELDS.items() if key not in {b'Flags', b'Volume size'}}


def expected_tcrypt_header(cipher, *, compact=False):
    if cipher not in TCRYPT_CIPHERS:
        raise ValueError('unknown fixed VeraCrypt cipher')
    fields = COMPACT if compact else HEADER_FIELDS
    return {'format': 'veracrypt', 'cipher': cipher} | {name: value for name, value, _ in fields.values()}


HEADER_CHECKS = {name for name, _, _ in HEADER_FIELDS.values()} | {'banner', 'cipher', 'unique'}
COMPACT_CHECKS = HEADER_CHECKS - {'flags', 'payload_bytes'}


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
    compact = fields.keys() == (COMPACT.keys() | {b'Cipher chain'}) and fields.get(b'Sector size') == b'512'
    expected = COMPACT if compact else HEADER_FIELDS
    if compact:
        for name in HEADER_CHECKS - COMPACT_CHECKS:
            del checks[name]
    checks.update({name: fields.get(label) == raw for label, (name, _, raw) in expected.items()})
    checks['cipher'] = any(fields.get(b'Cipher chain') == cipher.encode('ascii') for cipher in TCRYPT_CIPHERS)
    if not all(checks.values()):
        return None
    for cipher in TCRYPT_CIPHERS:
        if fields.get(b'Cipher chain') == cipher.encode('ascii'):
            return expected_tcrypt_header(cipher, compact=compact)
    return None
