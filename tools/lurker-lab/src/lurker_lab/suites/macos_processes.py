"""Parse native lsof references to one owned application namespace."""


def app_references(observation, prefix):
    import re
    from pathlib import PurePosixPath
    if (not isinstance(prefix, str) or not PurePosixPath(prefix).is_absolute() or str(PurePosixPath(prefix)) != prefix
            or any(part in {'', '.', '..'} for part in prefix[1:].split('/'))):
        raise ValueError('Mac process inventory requires one canonical complete app prefix')
    if (not isinstance(observation, dict) or set(observation) != {'exit', 'stdout', 'stderr'}
            or type(observation['exit']) is not int or observation['exit'] not in {0, 1}
            or not isinstance(observation['stdout'], str) or not isinstance(observation['stderr'], str)
            or observation['stderr'] or len(observation['stdout']) > 1024**2):
        raise ValueError('native Mac process inventory is incomplete or has diagnostics')
    data = observation['stdout']
    if observation['exit'] == 1 and not data:
        return []
    if not data or not data.endswith('\n') or '\x00' not in data:
        raise ValueError('native Mac process inventory lacks complete field records')
    pid, descriptor, named, result = None, None, False, set()
    for token in data.split('\x00'):
        token = token.lstrip('\n')
        if not token:
            continue
        kind, value = token[0], token[1:]
        if '\n' in value or '\r' in value:
            raise ValueError('native Mac process field contains an embedded line break')
        if kind == 'p':
            if descriptor is not None and not named:
                raise ValueError('native Mac process descriptor lacks its path')
            if re.fullmatch('[0-9]+', value) is None:
                raise ValueError('native Mac process has an invalid PID')
            pid, descriptor, named = int(value), None, False
        elif kind == 'f':
            if pid is None or not value or descriptor is not None and not named:
                raise ValueError('native Mac process has an unbound or incomplete descriptor')
            descriptor, named = value, False
        elif kind == 'n':
            if pid is None or descriptor is None or named:
                raise ValueError('native Mac file name is unbound or duplicated')
            if value.startswith('/System/Volumes/Data/'):
                value = value.removeprefix('/System/Volumes/Data')
            if value != prefix and not value.startswith(prefix + '/'):
                raise ValueError('native Mac process query returned an unrelated file')
            named = True
            result.add(pid)
        else:
            raise ValueError('native Mac process inventory contains an unexpected field')
    if not result or descriptor is not None and not named:
        raise ValueError('native Mac process inventory is empty or truncated')
    return sorted(result)
