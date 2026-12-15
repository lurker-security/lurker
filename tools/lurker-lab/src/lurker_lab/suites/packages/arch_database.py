"""Bind native pacman registration and removal scope to the admitted package."""

import re


def database_sections(data):
    if not isinstance(data, bytes) or len(data) > 2 * 1024**2 or b'\0' in data or b'\r' in data:
        raise ValueError('Arch package registration is oversized or has ambiguous separators')
    result, current = {}, None
    for line in data.decode('utf-8', errors='strict').split('\n'):
        if not line:
            continue
        if any(ord(char) < 32 for char in line):
            raise ValueError('Arch package registration contains a control character')
        if line.startswith('%'):
            if re.fullmatch('%[A-Z][A-Z0-9_]*%', line) is None or line in result:
                raise ValueError('Arch package registration repeats or corrupts a section')
            current = line
            result[current] = []
        elif current is None:
            raise ValueError('Arch package registration has data outside a section')
        else:
            result[current].append(line)
    return result


def inspect_database(description, file_data, candidate, audit):
    metadata, entries = database_sections(description), database_sections(file_data)
    expected = {'%NAME%': ['lurker'], '%BASE%': ['lurker'], '%VERSION%': [candidate['version'] + '-1'],
                '%ARCH%': [candidate['architecture']], '%LICENSE%': ['GPL-3.0-only'], '%XDATA%': ['pkgtype=pkg']}
    if any(metadata.get(name) != values for name, values in expected.items()):
        raise ValueError('installed Arch registration differs from the admitted candidate')
    dependencies = audit['metadata']['dependencies']
    if set(metadata.get('%DEPENDS%', [])) != set(dependencies) or len(metadata.get('%DEPENDS%', [])) != len(dependencies):
        raise ValueError('installed Arch dependencies differ from the audited package')
    if not set(entries) <= {'%FILES%', '%BACKUP%'} or entries.get('%BACKUP%', []):
        raise ValueError('installed Arch registration has unexpected removal or backup scope')
    paths = list(candidate['files']) + [name + '/' for name in audit['directories']]
    if set(entries.get('%FILES%', [])) != set(paths) or len(entries.get('%FILES%', [])) != len(paths):
        raise ValueError('installed Arch file list differs from the audited archive scope')
    return {'valid': True, 'files': len(candidate['files']), 'directories': len(audit['directories']), 'backup_files': 0}
