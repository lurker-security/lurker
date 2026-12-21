"""Keep only fixed error terms from a failed private command."""

TERMS = (
    'Permission denied', 'Operation not permitted', 'Authorization failed', 'Read-only file system',
    'No such file or directory', 'No space left on device', 'Invalid argument', 'Operation not supported',
    'Device busy', 'Device or resource busy', 'Not a directory', 'File exists', 'Input/output error',
    'Failed to start', 'Failed to inspect', 'Failed to create', 'Failed to mount', 'Failed to format',
    'No free NetBSD', 'CGD parameters', 'cgdconfig', 'vndconfig', 'newfs', 'mount_ffs',
    'cryptsetup', 'losetup', 'mkfs', 'fusermount', 'FUSE permissions', 'access to /dev/fuse',
    'filesystem shutdown', 'LUKS provider', 'LUKS worker', 'VeraCrypt', 'userspace filesystem',
    'mountpoint', 'session registry', 'backing file', 'source identity', 'source file',
    'not found', 'not installed', 'unavailable', 'timed out', 'already mounted', 'unsupported',
)


def error_terms(data):
    lower = data.lower()
    return [term for term in TERMS if term.lower().encode('ascii') in lower][:4]


def valid_terms(items):
    return (isinstance(items, list) and len(items) <= 4
            and items == [term for term in TERMS if term in items])
