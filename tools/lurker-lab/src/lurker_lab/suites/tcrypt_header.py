"""Recognize the native VeraCrypt header for the 512 MiB V09 file."""


TCRYPT_CIPHERS = ('aes', 'serpent', 'twofish')
HEADER_FIELDS = {
    b'Version': b'5',
    b'Flags': b'0x0',
    b'Sector size': b'512 [bytes]',
    b'MK offset': b'131072 [bytes]',
    b'Volume size': b'536608768 [bytes]',
    b'PBKDF2 hash': b'sha512',
    b'Cipher mode': b'xts-plain64',
    b'MK bits': b'512',
}


def tcrypt_header_cipher(transcript):
    """Return an admitted cipher only after the header and all fixed fields match."""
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
    if any(fields.get(name) != value for name, value in HEADER_FIELDS.items()):
        return None
    return next((cipher for cipher in TCRYPT_CIPHERS if fields.get(b'Cipher chain') == cipher.encode('ascii')), None)
