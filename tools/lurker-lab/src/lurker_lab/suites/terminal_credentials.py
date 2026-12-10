"""Validate the ordinary and passphrase-entry terminal control values."""


PASSPHRASE_ENTRY = 'passphrase-entry'
TERMINAL_INPUT_ERROR = 'terminal credentials must be private printable bytes for each declared prompt'


def decode_terminal_credentials(values, mode, withhold_output):
    if mode not in (None, PASSPHRASE_ENTRY) or (mode is not None and not withhold_output):
        raise ValueError('Passphrase-entry controls require private terminal output')
    minimum = 0 if withhold_output and mode is None else 1
    if not isinstance(values, list) or not minimum <= len(values) <= 8:
        raise ValueError('invalid private terminal credentials')
    if mode == PASSPHRASE_ENTRY:
        if values == [None]:
            return [None]
        if any(not isinstance(value, str) or value and not value.isprintable() for value in values):
            raise ValueError('Passphrase-entry values require printable UTF-8 or one cancellation')
        encoded = [value.encode('utf-8') for value in values]
        if any(len(secret) > 256 for secret in encoded):
            raise ValueError('Passphrase-entry value exceeds its native byte limit')
        return encoded
    if any(not isinstance(value, str) or not 16 <= len(value) <= 256
           or any(ord(char) < 32 or ord(char) > 126 for char in value) for value in values):
        raise ValueError('invalid private terminal credentials')
    return [value.encode('ascii') for value in values]


def encode_terminal_credentials(credentials, mode, withhold_output):
    if not isinstance(credentials, list) or any(secret is not None and type(secret) is not bytes for secret in credentials):
        raise ValueError(TERMINAL_INPUT_ERROR)
    encoding = 'utf-8' if mode == PASSPHRASE_ENTRY else 'ascii'
    try:
        values = [None if secret is None else secret.decode(encoding) for secret in credentials]
    except UnicodeError:
        raise ValueError(TERMINAL_INPUT_ERROR) from None
    try:
        decode_terminal_credentials(values, mode, withhold_output)
    except ValueError:
        if mode is None:
            raise ValueError(TERMINAL_INPUT_ERROR) from None
        raise
    return values
