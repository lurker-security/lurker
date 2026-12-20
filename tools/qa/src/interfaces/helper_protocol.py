"""Frozen S02 helper protocol expectations, independent of candidate output."""

from lurker_lab.suites.bundles import load_json


SYSTEMS = {'Linux', 'Darwin', 'FreeBSD', 'DragonFly', 'NetBSD', 'OpenBSD'}
INVALID_REQUEST = b'{invalid\n'
DECODE_DIAGNOSTIC = 'Failed to decode helper request: '


def helper_capabilities(system):
    if system not in SYSTEMS:
        raise ValueError('unknown native helper protocol profile')
    linux, mac = system == 'Linux', system == 'Darwin'
    return {'protocol_version': 3, 'unlock_protocol': 1, 'maintenance_protocol': 1,
            'session_protocol': 1, 'vault_mode_protocol': 2, 'luks_session_protocol': 2 if linux else None,
            'directory_backends': True, 'folder_supervision_protocol': 1,
            'native_volume_listing': 1 if system in SYSTEMS - {'Linux', 'Darwin'} else None,
            'dragonfly_directory_protocol': 1 if system == 'DragonFly' else None,
            'cryptomator_fence_protocol': 1 if mac else None,
            'cryptomator_managed_close_protocol': 1 if system == 'FreeBSD' else None,
            'freebsd_native_guardian_protocol': 1 if system == 'FreeBSD' else None,
            'macos_native_guardian_protocol': 1 if mac else None,
            'raid1c_members': system == 'OpenBSD', 'dragonfly_veracrypt_filesystem': system == 'DragonFly',
            'noninteractive_sudo': not mac, 'trusted_privileged_tools': not mac,
            'unprivileged_veracrypt': linux, 'userspace_backend_protocol': 5 if linux else None,
            'userspace_backend_ready': None, 'userspace_backend_error': None,
            'linux_loop_lease_protocol': 1 if linux else None,
            'keyfile_authentication': True, 'luks_keyslots': linux}


def helper_json(content):
    if type(content) is not bytes or not 1 <= len(content) <= 65536:
        return None
    try:
        value = load_json(content)
        return value if isinstance(value, dict) else None
    except (ValueError, UnicodeError, RecursionError):
        return None


def capabilities_match(value, expected):
    return (isinstance(value, dict) and isinstance(expected, dict) and value.keys() == expected.keys()
            and all(type(value[name]) is type(required) and value[name] == required
                    for name, required in expected.items()))


def invalid_request_refused(value):
    if not isinstance(value, dict) or set(value) != {'ok', 'logs', 'error'} or value['ok'] is not False:
        return False
    error, logs = value['error'], value['logs']
    return (isinstance(error, str) and error.startswith(DECODE_DIAGNOSTIC) and len(error) > len(DECODE_DIAGNOSTIC)
            and isinstance(logs, list) and len(logs) == 1 and isinstance(logs[0], dict)
            and logs[0] == {'level': 'error', 'message': error})
