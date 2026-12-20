"""Validate NetBSD package metadata as data, without interpreting directives."""

import re

from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
from .pkg_package import runtime_setup
from .bsd_payload import validate_bsd_files


PREFIX = 'usr/pkg/'


def validate_dependencies(dependencies):
    if (not isinstance(dependencies, list) or any(not isinstance(name, str) or len(name) > 255
            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_+.-]*-[0-9][A-Za-z0-9._+]*', name) is None for name in dependencies)
            or dependencies != sorted(set(dependencies)) or len(dependencies) > 10000):
        raise ValueError('NetBSD dependencies must be ordered unique exact native package identities')


def inspect_build_info(data, release, architecture, pkgtools_version):
    if (not isinstance(release, str) or re.fullmatch(r'[0-9]+\.[0-9]+[A-Za-z0-9._-]*', release) is None
            or architecture not in {'x86_64', 'aarch64'} or not isinstance(pkgtools_version, str)
            or re.fullmatch('[0-9]{8}', pkgtools_version) is None):
        raise ValueError('NetBSD build information requires its observed native release, architecture and pkgtools version')
    if not isinstance(data, bytes) or not 0 < len(data) <= 1024**2 or b'\0' in data or b'\r' in data:
        raise ValueError('NetBSD build information is empty, oversized or has ambiguous separators')
    expected = {'OPSYS': 'NetBSD', 'OS_VERSION': release, 'MACHINE_ARCH': architecture, 'PKGTOOLS_VERSION': pkgtools_version,
                'PKGPATH': 'security/lurker', 'CATEGORIES': 'security', 'LICENSE': 'gnu-gpl-v3'}
    observed = {}
    for line in data.decode('utf-8', errors='strict').removesuffix('\n').split('\n'):
        if '=' not in line or any(ord(char) < 32 for char in line):
            raise ValueError('NetBSD build information has a malformed field')
        name, value = line.split('=', 1)
        if name in observed:
            raise ValueError('NetBSD build information repeats a scalar field')
        observed[name] = value
    if observed != expected:
        raise ValueError('NetBSD package build context differs from its native and fixed package identity')
    return {'system': 'NetBSD', 'release': release, 'architecture': architecture, 'pkgtools_version': pkgtools_version,
            'pkgpath': 'security/lurker', 'license': 'gnu-gpl-v3'}


def inspect_plist(data, files, version, dependencies, native_md5):
    validate_bsd_files(files, PREFIX)
    validate_dependencies(dependencies)
    regular = {name for name, record in files.items() if 'symlink' not in record}
    if (not isinstance(version, str) or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None or len(version) > 100
            or not isinstance(native_md5, dict) or set(native_md5) != regular
            or any(not isinstance(value, str) or re.fullmatch('[a-f0-9]{32}', value) is None for value in native_md5.values())):
        raise ValueError('NetBSD packing list lacks its fixed version or complete independent native checksum set')
    if (not isinstance(data, bytes) or not 0 < len(data) <= 32 * 1024**2 or not data.endswith(b'\n')
            or b'\0' in data or b'\r' in data):
        raise ValueError('NetBSD packing list is empty, oversized or has ambiguous separators')
    lines = data.decode('utf-8', errors='strict').split('\n')[:-1]
    if any(not line or len(line) > 16384 or any(ord(char) < 32 for char in line) for line in lines):
        raise ValueError('NetBSD packing list has an empty, oversized or ambiguous record')
    if lines[:2] != ['@name lurker-' + version, '@cwd /usr/pkg']:
        raise ValueError('NetBSD packing list has a different package identity or installation prefix')
    position, observed = 2, {'@blddep': [], '@pkgdep': []}
    while position < len(lines) and lines[position] != '@owner root':
        fields = lines[position].split(' ', 1)
        if len(fields) != 2 or fields[0] not in observed:
            raise ValueError('NetBSD packing list has an unapproved header directive')
        observed[fields[0]].append(fields[1])
        position += 1
    runtime = sorted('>='.join(owner.rsplit('-', 1)) for owner in dependencies)
    if (sorted(observed['@blddep']) != dependencies or sorted(observed['@pkgdep']) != runtime
            or lines[position:position+2] != ['@owner root', '@group wheel']):
        raise ValueError('NetBSD packing list dependencies or root/wheel ownership differ from the verified inputs')
    position += 2
    for name, record in sorted(files.items()):
        relative = name.removeprefix(PREFIX)
        if (relative not in DESKTOP_PATHS and re.fullmatch(r'[A-Za-z0-9_./+-]+', relative) is None):
            raise ValueError('NetBSD payload name is outside the admitted packing-list syntax')
        expected = '@comment Symlink:' + record['symlink'] if 'symlink' in record else '@comment MD5:' + native_md5[name]
        if lines[position:position+2] != [relative, expected]:
            raise ValueError('NetBSD packing list path, order or native checksum differs from the verified payload')
        position += 2
    tail = ['@cwd /usr/pkg', '@ignore', '+COMMENT', '@ignore', '+DESC', '@ignore', '+BUILD_INFO']
    setup = runtime_setup(files, PREFIX)
    if setup:
        if lines[position:position+2] != ["@exec /bin/sh /usr/pkg/share/lurker/lurker_runtime install",
                                         "@unexec /bin/sh /etc/rc.d/lurker_runtime remove"]:
            raise ValueError("unexpected runtime setup directives")
        position += 2
    if lines[position:] != tail:
        raise ValueError('NetBSD packing list has executable directives, extra paths or unexpected control scope')
    return {'name': 'lurker', 'version': version, 'prefix': '/usr/pkg', 'dependencies': dependencies,
            'files': sorted(files), 'native_md5': native_md5, 'executable_directives_absent': not setup}
