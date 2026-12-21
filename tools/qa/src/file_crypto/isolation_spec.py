"""Validate a complete frozen E11 root description before administrator changes."""

from pathlib import PurePosixPath

from lurker_lab.suites.packages.elf_runtime import MAX_TOTAL, SYSTEMS
from .file_discovery import absolute_path, runtime_candidates
from .isolation_files import validate_runtime_file
from .isolation_input import public_input_bytes


def validate_isolation_spec(specification, login_uid):
    names = {'schema', 'system', 'entry', 'missing', 'search_path', 'files'}
    if isinstance(specification, dict) and specification.get('schema') in (2, 3):
        names.add('io_profile')
        if specification['schema'] == 3:
            names.add('public_input')
    if (not isinstance(specification, dict) or set(specification) != names
            or type(specification['schema']) is not int or specification['schema'] not in {1, 2, 3}
            or (specification['schema'] in {2, 3} and specification['io_profile'] != 'file')
            or specification['system'] not in SYSTEMS or specification['missing'] not in {'gnupg', 'openssl'}
            or not isinstance(specification['files'], list) or not 1 <= len(specification['files']) <= 256):
        raise ValueError('isolated root specification has an invalid schema or selection')
    if specification['schema'] == 3:
        public_input_bytes(specification['public_input'])
    entry = absolute_path(specification['entry'])
    if entry not in {'/usr/lib/lurker/bin/lurker', '/usr/local/bin/lurker', '/usr/pkg/bin/lurker'}:
        raise ValueError('isolated root entry differs from an admitted installed CLI layout')
    records = {}
    for record in specification['files']:
        path, source = validate_runtime_file(record, login_uid)
        if path in records:
            raise ValueError('isolated root repeats a path')
        records[path] = record
    missing = runtime_candidates(specification['missing'], specification['search_path'], records)
    if set(records).intersection(missing):
        raise ValueError('isolated root contains the missing dependency')
    other = 'openssl' if specification['missing'] == 'gnupg' else 'gnupg'
    available = runtime_candidates(other, specification['search_path'], records)
    if entry not in records or not records[entry]['identity']['mode'] & 0o111:
        raise ValueError('isolated root lacks its executable installed entry')
    present = sorted(set(available) & set(records))
    if not present:
        raise ValueError('isolated root must retain the other optional dependency')
    total = sum(record['identity']['bytes'] for record in records.values())
    if total > MAX_TOTAL:
        raise ValueError('isolated root runtime exceeds its total byte bound')
    for path, record in records.items():
        if any(str(parent) in records for parent in PurePosixPath(path).parents):
            raise ValueError('isolated root file conflicts with a required parent directory')
        header = record['elf']
        if any(header[name] != records[entry]['elf'][name] for name in ('class', 'byte_order', 'machine')):
            raise ValueError('isolated root contains a different machine ABI')
        if header['interpreter'] is not None and header['interpreter'] not in records:
            raise ValueError('isolated root omits a required ELF interpreter')
    return {'schema': 1, 'system': specification['system'], 'entry': entry,
            'missing': specification['missing'], 'missing_candidates': missing,
            'present_backend': other, 'present_candidates': present, 'files': len(records), 'bytes': total}
