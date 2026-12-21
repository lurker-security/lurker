"""Validate Portage registration data and its exact candidate removal scope."""

import re

from lurker_lab.common.formats.gentoo_metadata import DEPENDENCIES, repository_files
from lurker_lab.common.formats.linux_payload import validate_files
from lurker_lab.suites.schema import evidence_path


EMPTY_FIELDS = {'BDEPEND', 'DEPEND', 'PDEPEND', 'INHERITED', 'IUSE'}
IDENTITY_FIELDS = {'CATEGORY', 'PF', 'EAPI', 'SLOT', 'repository', 'LICENSE', 'DEFINED_PHASES', 'RDEPEND', 'RESTRICT', 'KEYWORDS', 'CONTENTS', 'USE', 'IUSE_EFFECTIVE'}


def contents_records(data):
    if not isinstance(data, bytes) or not 0 < len(data) <= 32 * 1024**2:
        raise ValueError('Portage CONTENTS must be bounded nonempty bytes')
    records = {}
    for line in data.decode('utf-8', errors='strict').split('\n'):
        if not line:
            continue
        if len(line) > 16384 or any(ord(char) < 32 for char in line) or ' ' not in line:
            raise ValueError('Portage CONTENTS has malformed separators or a control character')
        kind, body = line.split(' ', 1)
        if kind == 'dir':
            name, record = body, {'kind': kind}
        elif kind == 'obj':
            parts = body.rsplit(' ', 2)
            if len(parts) != 3 or re.fullmatch('[a-f0-9]{32}', parts[1]) is None:
                raise ValueError('Portage object lacks its native MD5 and modification time')
            name, checksum, modified = parts
            record = {'kind': kind, 'md5': checksum}
        elif kind == 'sym':
            parts = body.rsplit(' ', 1)
            if len(parts) != 2 or parts[0].count(' -> ') != 1:
                raise ValueError('Portage symlink has an ambiguous target or modification time')
            name, target = parts[0].split(' -> ', 1)
            modified = parts[1]
            if not target:
                raise ValueError('Portage symlink has an empty target')
            record = {'kind': kind, 'symlink': target}
        else:
            raise ValueError('Portage CONTENTS includes a special or unknown removal object')
        if kind != 'dir':
            if re.fullmatch('[0-9]{1,20}', modified) is None or int(modified) >= 2**63:
                raise ValueError('Portage CONTENTS has an invalid modification time')
            record['mtime'] = int(modified)
        if not name.startswith('/'):
            raise ValueError('Portage removal object is not an absolute native path')
        relative = evidence_path(name[1:])
        if relative in records or len(records) >= 250000:
            raise ValueError('Portage CONTENTS has duplicate or excessive removal objects')
        records[relative] = record
    return records


def inspect_database(records, files, directories, version, commit, architecture, glibc_floor, *, native_glibc=None):
    validate_files(files)
    repository, _ = repository_files(version, commit, architecture, glibc_floor)
    ebuild = 'lurker-' + version + '.ebuild'
    required = IDENTITY_FIELDS | {ebuild}
    if (not isinstance(records, dict) or not required <= set(records) or set(records) - required - EMPTY_FIELDS
            or any(not isinstance(value, bytes) or len(value) > (32 * 1024**2 if name == 'CONTENTS' else 1024**2)
                   for name, value in records.items())):
        raise ValueError('Portage registration lacks its fixed bounded metadata projection')
    metadata = {name: value.decode('utf-8', errors='strict').strip() for name, value in records.items() if name != 'CONTENTS'}
    identity = {'CATEGORY': 'app-crypt', 'PF': 'lurker-' + version, 'EAPI': '8', 'SLOT': '0',
                'repository': 'lurker-local', 'LICENSE': 'GPL-3', 'DEFINED_PHASES': 'install postinst',
                'KEYWORDS': '~' + {'x86_64': 'amd64', 'aarch64': 'arm64'}[architecture]}
    if (any(metadata[name] != expected for name, expected in identity.items()) or any(metadata.get(name, '') for name in EMPTY_FIELDS)
            or records[ebuild] != repository['repository/app-crypt/lurker/' + ebuild]):
        raise ValueError('Portage installed identity, ebuild or executable phase set differs from the audited recipe')
    requirements = {'>=sys-libs/glibc-' + glibc_floor, *DEPENDENCIES}
    dependencies = metadata['RDEPEND'].split()
    injected = None
    if (re.fullmatch(r'>=sys-libs/glibc-[0-9][A-Za-z0-9_.+-]*', native_glibc or '')
            and len(dependencies) == len(requirements) + 1
            and dependencies[-1] == native_glibc):
        injected = dependencies.pop()
    if (set(dependencies) != requirements or len(dependencies) != len(requirements)
            or sorted(metadata['RESTRICT'].split()) != ['fetch', 'mirror', 'strip']):
        raise ValueError('Portage installed runtime dependencies or restrictions differ from the audited recipe')
    effective, selected = metadata['IUSE_EFFECTIVE'].split(), metadata['USE'].split()
    if (any(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_+@-]*', flag) is None for flag in effective + selected)
            or len(effective) != len(set(effective)) or len(selected) != len(set(selected)) or not set(selected) <= set(effective)):
        raise ValueError('Portage selected USE flags differ from its native effective implicit flag set')
    if (not isinstance(directories, list) or any(not isinstance(name, str) for name in directories)
            or directories != sorted(set(directories)) or set(directories) & set(files)):
        raise ValueError('Portage inspection requires the exact audited directory inventory')
    for name in directories:
        evidence_path(name)
    contents = contents_records(records['CONTENTS'])
    if set(contents) != set(files) | set(directories):
        raise ValueError('Portage removal scope differs from the audited file and directory set')
    for name, actual in contents.items():
        if name in directories:
            valid = actual == {'kind': 'dir'}
        elif 'symlink' in files[name]:
            valid = actual['kind'] == 'sym' and actual['symlink'] == files[name]['symlink']
        else:
            valid = actual['kind'] == 'obj'
        if not valid:
            raise ValueError('Portage removal object type or symlink target differs from the audited payload')
    scope = {'name': 'app-crypt/lurker', 'version': version, 'repository': 'lurker-local',
             'files': sorted(files), 'directories': directories, 'contents': contents, 'removal_scope_valid': True}
    if injected is not None:
        scope['injected_glibc_dependency'] = injected
    return scope
