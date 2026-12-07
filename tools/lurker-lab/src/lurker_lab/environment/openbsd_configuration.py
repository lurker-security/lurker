"""Preserve native sysctl settings when enabling OpenBSD map inspection."""


def memory_configuration(data):
    """Return the last configured value and an idempotent, bounded update."""
    if not isinstance(data, bytes) or len(data) > 1024**2 or b'\0' in data:
        raise ValueError('OpenBSD sysctl configuration is invalid or exceeds its bound')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('OpenBSD sysctl configuration is not UTF-8') from error
    value = None
    for line in text.splitlines():
        key, separator, item = line.partition('#')[0].partition('=')
        if key.strip() != 'kern.allowkmem':
            continue
        if not separator or item.strip() not in {'0', '1'}:
            raise ValueError('OpenBSD kern.allowkmem has an unknown assignment')
        value = item.strip()
    if value == '1':
        return value, data
    addition = b'\n# lurker-lab native process memory-map inspection\nkern.allowkmem=1\n'
    if len(data) + len(addition) > 1024**2:
        raise ValueError('OpenBSD sysctl update exceeds its configuration bound')
    return value, data + addition
