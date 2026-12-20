"""Freeze an E11 runtime from an admitted installed CLI and one retained tool."""

from pathlib import PurePosixPath

from lurker_lab.suites.packages.elf_runtime import SYSTEMS, runtime_manifest
from .isolation_spec import validate_isolation_spec


def freeze_file_root(binary, installed, retained, system, uid, missing, packet, query):
    if system not in SYSTEMS or missing not in {'gnupg', 'openssl'}:
        raise ValueError('dependency isolation requires an assigned native VM and optional backend')
    records = {}
    retained_path = None
    for executable, is_cli in ((binary, True), (retained, False)):
        manifest = runtime_manifest(executable, system, query)
        entry = next(record for record in manifest['files'] if record['path'] == manifest['entry'])
        if is_cli:
            expected = installed['files'].get(entry['source'].lstrip('/'), {})
            if (manifest['entry'] != binary or installed['path'] != binary or expected.get('executable') is not True
                    or expected.get('sha256') != entry['sha256'] or entry['identity']['uid'] != 0):
                raise ValueError('isolated CLI bytes differ from the admitted installed inventory')
        for record in manifest['files']:
            path = record['path']
            if not is_cli and path == manifest['entry']:
                leaf = PurePosixPath(path).name
                if missing == 'gnupg' and leaf != 'openssl':
                    path = '/usr/local/bin/eopenssl'
                elif missing == 'openssl' and leaf not in {'gpg', 'gpg2'}:
                    path = str(PurePosixPath(path).with_name('gpg'))
                retained_path = path
            frozen = record | {'path': path}
            if path in records and records[path] != frozen:
                raise ValueError('isolated CLI and retained backend have conflicting runtime objects')
            records[path] = frozen
    search = ':'.join(dict.fromkeys([str(PurePosixPath(retained_path).parent), '/usr/local/bin', '/usr/pkg/bin', '/usr/bin', '/bin']))
    specification = {'schema': 3, 'system': system, 'entry': binary, 'missing': missing, 'search_path': search,
                     'files': [records[name] for name in sorted(records)], 'io_profile': 'file', 'public_input': packet}
    validate_isolation_spec(specification, uid)
    return specification
