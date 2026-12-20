"""Validate OpenBSD dependency declarations and packing lists as bounded data."""

import base64
import re

from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
from .pkg_package import runtime_setup
from .bsd_payload import validate_bsd_files
from lurker_lab.common.validation import digest


PREFIX = 'usr/local/'


def validate_dependencies(dependencies):
    if not isinstance(dependencies, dict) or len(dependencies) > 10000:
        raise ValueError('OpenBSD dependencies must be a bounded native package-path mapping')
    owners = set()
    for path, record in dependencies.items():
        if (not isinstance(path, str) or len(path) > 1024 or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9/_.,+-]*', path) is None
                or '/' not in path or any(part in {'', '.', '..'} for part in path.split(',', 1)[0].split('/'))
                or not isinstance(record, list) or len(record) != 2 or any(not isinstance(value, str) or len(value) > 255 for value in record)):
            raise ValueError('OpenBSD dependency has an unsafe package path or native identity')
        pattern, owner = record
        match = re.fullmatch(r'([A-Za-z0-9][A-Za-z0-9_+.-]*)-[0-9][A-Za-z0-9._+-]*', owner)
        if match is None or pattern != match[1]+'-*' or owner in owners:
            raise ValueError('OpenBSD dependency pattern differs from its unique exact native owner')
        owners.add(owner)
    return dependencies


def validate_wantlibs(wantlibs):
    if (not isinstance(wantlibs, list) or len(wantlibs) > 10000 or any(not isinstance(value, str) or len(value) > 255
            or re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.+-]*\.[0-9]+\.[0-9]+', value) is None for value in wantlibs)
            or wantlibs != sorted(set(wantlibs))):
        raise ValueError('OpenBSD shared-library requirements must be ordered unique native name and version records')
    return wantlibs


def inspect_plist(data, files, version, architecture, dependencies, wantlibs, sizes, description):
    validate_bsd_files(files, PREFIX)
    validate_dependencies(dependencies)
    validate_wantlibs(wantlibs)
    regular = {name for name, record in files.items() if 'symlink' not in record}
    if (not isinstance(version, str) or len(version) > 100 or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None
            or architecture not in {'amd64', 'arm64'} or not isinstance(sizes, dict) or set(sizes) != regular
            or any(type(value) is not int or not 0 <= value <= 1024**3 for value in sizes.values())
            or not isinstance(description, bytes) or not 0 < len(description) <= 1024**2
            or not description.startswith(b'encrypted storage manager\n') or b'\0' in description or b'\r' in description):
        raise ValueError('OpenBSD packing list lacks its fixed package identity or complete independent sizes and description')
    description.decode('utf-8', errors='strict')
    if (not isinstance(data, bytes) or not 0 < len(data) <= 32*1024**2 or not data.endswith(b'\n') or b'\0' in data or b'\r' in data):
        raise ValueError('OpenBSD packing list is empty, oversized or has ambiguous separators')
    lines = data.decode('utf-8', errors='strict').split('\n')[:-1]
    if any(not line or len(line) > 16384 or any(ord(char) < 32 for char in line) for line in lines):
        raise ValueError('OpenBSD packing list contains an empty, oversized or ambiguous record')
    import hashlib
    description_sha = base64.b64encode(hashlib.sha256(description).digest()).decode('ascii')
    header = ['@name lurker-'+version, '@comment pkgpath=security/lurker ftp=no', '@arch '+architecture,
              '+DESC', '@sha '+description_sha, '@size '+str(len(description))]
    if lines[:len(header)] != header:
        raise ValueError('OpenBSD packing list has a different identity, architecture, package path or description')
    position, observed_dependencies, observed_libraries = len(header), [], []
    while position < len(lines) and lines[position] != '@cwd /usr/local':
        line = lines[position]
        if line.startswith('@depend '):
            observed_dependencies.append(line.removeprefix('@depend '))
        elif line.startswith('@wantlib '):
            observed_libraries.append(line.removeprefix('@wantlib '))
        else:
            raise ValueError('OpenBSD packing list has an unapproved header directive')
        position += 1
    expected_dependencies = [path+':'+':'.join(record) for path, record in sorted(dependencies.items())]
    if (sorted(observed_dependencies) != expected_dependencies or sorted(observed_libraries) != wantlibs
            or lines[position:position+3] != ['@cwd /usr/local', '@owner root', '@group wheel']):
        raise ValueError('OpenBSD packing list dependencies, shared libraries, prefix or root/wheel ownership changed')
    position += 3
    timestamps = {}
    for name, record in sorted(files.items()):
        relative = name.removeprefix(PREFIX)
        if (relative not in DESKTOP_PATHS and re.fullmatch(r'[A-Za-z0-9_./+-]+', relative) is None) or lines[position:position+1] != [relative]:
            raise ValueError('OpenBSD packing list payload path or order differs from the verified stage')
        position += 1
        if 'symlink' in record:
            if lines[position:position+1] != ['@symlink '+record['symlink']]:
                raise ValueError('OpenBSD packing list symlink differs from the verified payload')
            position += 1
        else:
            expected_sha = base64.b64encode(bytes.fromhex(digest(record['sha256']))).decode('ascii')
            if lines[position:position+2] != ['@sha '+expected_sha, '@size '+str(sizes[name])]:
                raise ValueError('OpenBSD packing list digest or size differs from the complete archive inventory')
            position += 2
            match = re.fullmatch(r'@ts ([0-9]{1,19})', lines[position]) if position < len(lines) else None
            if match is None or int(match[1]) >= 2**63:
                raise ValueError('OpenBSD packing list lacks its bounded native file timestamp')
            timestamps[name] = int(match[1])
            position += 1
    setup = runtime_setup(files, PREFIX)
    if setup:
        if lines[position:position+2] != ["@exec /bin/sh /usr/local/share/lurker/lurker_runtime install",
                                         "@unexec /bin/sh /etc/rc.d/lurker_runtime remove"]:
            raise ValueError("unexpected runtime setup directives")
        position += 2
    if position != len(lines):
        raise ValueError('OpenBSD packing list has executable directives, extra files or unexpected removal scope')
    return {'schema': 1, 'name': 'lurker-'+version, 'architecture': architecture, 'prefix': '/usr/local',
            'dependencies': dependencies, 'wantlibs': wantlibs, 'files': sorted(files), 'sizes': sizes,
            'timestamps': timestamps, 'executable_directives_absent': not setup}
