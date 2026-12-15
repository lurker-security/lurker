"""Bind the complete protected Portage registration to installed candidate bytes."""

import hashlib
from pathlib import Path
import re

from .gentoo_database import EMPTY_FIELDS, IDENTITY_FIELDS, inspect_database
from .gentoo_native import reference_inventory
from lurker_lab.suites.linux.linux_guard import root_path


def registration_snapshot(registration, candidate, audit):
    root_path(registration, True)
    inventory = reference_inventory(registration)
    if len(inventory) > 512 or sum(record.get('bytes', 0) for record in inventory.values()) > 64 * 1024**2:
        raise ValueError('Portage candidate registration exceeds its bounded metadata inventory')
    names = EMPTY_FIELDS | IDENTITY_FIELDS | {'lurker-' + candidate['version'] + '.ebuild'}
    projection = {}
    for name in names:
        path = registration/name
        if name in EMPTY_FIELDS and not path.exists() and not path.is_symlink():
            continue
        path = root_path(path)
        if path.stat().st_size > (32 * 1024**2 if name == 'CONTENTS' else 1024**2):
            raise ValueError('Portage candidate metadata projection exceeds its byte limit')
        projection[name] = path.read_bytes()
    providers = []
    for path in root_path(registration.parent.parent/'sys-libs', True).glob('glibc-*'):
        root_path(path, True)
        name = root_path(path/'PF').read_text().strip()
        slot = root_path(path/'SLOT').read_text().strip().partition('/')[0]
        if name == path.name and re.fullmatch(r'glibc-[0-9][A-Za-z0-9_.+-]*', name) and slot == '2.2':
            providers.append('>=sys-libs/' + name)
    inspected = inspect_database(projection, candidate['files'], audit['directories'], candidate['version'],
                                 candidate['source_commit'], candidate['architecture'], candidate['glibc_floor'],
                                 native_glibc=providers[0] if len(providers) == 1 else None)
    for name, record in inspected['contents'].items():
        path = Path('/') / name
        if record['kind'] == 'obj':
            root_path(path)
            with path.open('rb') as stream:
                # Portage uses MD5 as removal metadata. SHA-256 independently
                # binds the installed payload; this is only its native cross-check.
                actual = hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
            if actual != record['md5'] or int(path.stat().st_mtime) != record['mtime']:
                raise ValueError('Portage object metadata differs from the observed installed file')
        elif record['kind'] == 'sym' and int(path.lstat().st_mtime) != record['mtime']:
            raise ValueError('Portage symlink metadata differs from the observed installed link')
    if reference_inventory(registration) != inventory:
        raise ValueError('Portage candidate registration changed during its inspection')
    return {'inventory': inventory, 'scope': inspected}


def installation_evidence(registration, database, audit):
    """Publish the selected flags and sealed distfile without saved build environment data."""
    path = root_path(registration/'USE')
    expected = database['inventory']['USE']
    with path.open('rb') as stream:
        raw = stream.read(expected['bytes'] + 1)
    if len(raw) != expected['bytes'] or hashlib.sha256(raw).hexdigest() != expected['sha256']:
        raise ValueError('Portage USE flags changed after registration verification')
    scope = database['scope']
    evidence = {'atom': '=' + scope['name'] + '-' + scope['version'] + '::' + scope['repository'],
                'use_flags': sorted(raw.decode('utf-8', errors='strict').split()),
                'distfile': {'name': audit['metadata']['payload'], **audit['distfile']}}
    if 'injected_glibc_dependency' in scope:
        evidence['injected_glibc_dependency'] = scope['injected_glibc_dependency']
    return evidence
