"""Observe complete native OpenBSD registration and installed payload ownership."""

import hashlib
import re

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.packages.installed_files import observe_files
from .openbsd_database import inspect_database
from lurker_lab.common.openbsd_guard import root_path


def installed_state(candidate, audited, query, transaction):
    import os
    import stat

    version = candidate['version']
    if not isinstance(version, str) or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None or len(version) > 100:
        raise ValueError('OpenBSD installed state has an invalid package identity')
    if candidate['native']['database'] != '/var/db/pkg':
        raise ValueError('OpenBSD installed state requires its fixed native package database')
    database = root_path('/var/db/pkg', True)
    name = 'lurker-' + version
    registered = query(['/usr/sbin/pkg_info', '-q', '-e', 'lurker-*'])
    same_registration = registered == {'exit': 0, 'stdout': '', 'stderr': ''}
    absent_registration = registered == {'exit': 1, 'stdout': '', 'stderr': ''}
    registrations = sorted(str(path) for pattern in ('lurker-*', 'partial-lurker-*') for path in database.glob(pattern))
    if not (same_registration or absent_registration) or (same_registration and registrations != [str(database/name)]):
        raise ValueError('OpenBSD installed registration is neither absent nor the exact candidate')
    observed = observe_files(candidate['files'], layout='openbsd')
    roots = ('/usr/local/bin/lurker', '/usr/local/bin/lurker-helper', '/usr/local/bin/lurker-desktop',
             '/usr/local/libexec/lurker', '/usr/local/share/lurker')
    absent = (absent_registration and not registrations and len(observed['missing']) == observed['expected_files']
              and not any(os.path.lexists(path) for path in roots))
    installed = same_registration and observed['bytes_match'] and observed['admin_owned']
    registration, directories = None, {}
    if installed:
        root = root_path(database/name, True)
        members = sorted(os.listdir(root))
        required = {'+CONTENTS', '+DESC'}
        modes = {'+CONTENTS': 0o644, '+DESC': 0o444, '+REQUIRED_BY': 0o644, '+REQUIRING': 0o644}
        if not required <= set(members) or set(members) - modes.keys():
            raise ValueError('OpenBSD installed registration has unapproved controls or scripts')
        contents, inventory = {}, {}
        for member in members:
            path = root_path(root/member, single=True)
            before = path.stat()
            if stat.S_IMODE(before.st_mode) != modes[member] or before.st_size > (32*1024**2 if member == '+CONTENTS' else 1024**2):
                raise ValueError('OpenBSD installed control has an unsafe mode or oversized length')
            data = path.read_bytes()
            after = path.stat()
            identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            if identity != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(data) != before.st_size:
                raise ValueError('OpenBSD installed control changed during its observation')
            contents[member] = data
            inventory[member] = {'sha256': sha256_file(path), 'identity': list(identity), 'mode': modes[member]}
            if inventory[member]['sha256'] != hashlib.sha256(data).hexdigest():
                raise ValueError('OpenBSD installed control changed after its observation')
        inspected = inspect_database(contents, audited, transaction)
        listing = query(['/usr/sbin/pkg_info', '-q', '-L', name])
        paths = listing['stdout'].splitlines()
        # Native pkg_info retains one category separator in quiet output.
        if paths and paths[-1] == '':
            paths.pop()
        if (listing['exit'] != 0 or listing['stderr'] or len(paths) != len(candidate['files'])
                or set(paths) != {'/'+value for value in candidate['files']}):
            raise ValueError('OpenBSD native removal file list differs from the complete audited payload')
        info = root.stat()
        registration = {'schema': 1, 'path': str(root), 'device': info.st_dev, 'inode': info.st_ino,
                        'controls': inventory, 'audit': inspected}
        for value in audited['directories']:
            if value == 'usr/local/libexec/lurker' or value == 'usr/local/share/lurker' or value.startswith(('usr/local/libexec/lurker/', 'usr/local/share/lurker/')):
                path = root_path('/'+value, True)
                info = path.stat()
                if stat.S_IMODE(info.st_mode) != 0o755:
                    raise ValueError('OpenBSD installed private directory has an unsafe mode')
                directories[value] = {'device': info.st_dev, 'inode': info.st_ino, 'mode': 0o755}
    if not (absent or installed):
        raise ValueError('OpenBSD native registration and payload have an unresolved partial state')
    return {'schema': 1, 'registered': registered, 'files': observed, 'installed': installed, 'absent': absent,
            'registration': registration, 'directories': directories}
