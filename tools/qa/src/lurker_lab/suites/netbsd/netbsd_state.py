"""Observe complete native NetBSD registration and installed payload ownership."""

import hashlib
import re

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.packages.installed_files import observe_files
from .netbsd_database import inspect_database
from .netbsd_guard import root_path


def installed_state(candidate, audited, query):
    import os
    import stat

    version = candidate['version']
    if not isinstance(version, str) or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None or len(version) > 100:
        raise ValueError('NetBSD installed state has an invalid package identity')
    database = root_path(candidate['native']['database'], True)
    name = 'lurker-' + version
    registered = query(['/usr/sbin/pkg_info', '-K', str(database), '-e', 'lurker-[0-9]*'])
    same_registration = registered == {'exit': 0, 'stdout': name+'\n', 'stderr': ''}
    absent_registration = registered == {'exit': 1, 'stdout': '', 'stderr': ''}
    registrations = sorted(str(path) for path in database.glob('lurker-*'))
    if not (same_registration or absent_registration) or (same_registration and registrations != [str(database/name)]):
        raise ValueError('NetBSD installed registration is neither absent nor the exact candidate')
    observed = observe_files(candidate['files'], layout='netbsd')
    roots = ('/usr/pkg/bin/lurker', '/usr/pkg/bin/lurker-helper', '/usr/pkg/bin/lurker-desktop',
             '/usr/pkg/libexec/lurker', '/usr/pkg/share/lurker')
    absent = (absent_registration and not registrations and len(observed['missing']) == observed['expected_files']
              and not any(os.path.lexists(path) for path in roots))
    installed = same_registration and observed['bytes_match'] and observed['admin_owned']
    registration, directories = None, {}
    if installed:
        root = root_path(database/name, True)
        members = sorted(os.listdir(root))
        required = {'+CONTENTS', '+COMMENT', '+DESC', '+BUILD_INFO'}
        modes = {'+CONTENTS': 0o644, '+COMMENT': 0o444, '+DESC': 0o444, '+BUILD_INFO': 0o444,
                 '+REQUIRED_BY': 0o644, '+INSTALLED_INFO': 0o644}
        if not required <= set(members) or set(members) - modes.keys():
            raise ValueError('NetBSD installed registration has unapproved controls or scripts')
        contents, inventory = {}, {}
        for member in members:
            path = root_path(root/member, single=True)
            before = path.stat()
            if stat.S_IMODE(before.st_mode) != modes[member] or before.st_size > (32*1024**2 if member == '+CONTENTS' else 1024**2):
                raise ValueError('NetBSD installed control has an unsafe mode or oversized length')
            data = path.read_bytes()
            after = path.stat()
            identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            if identity != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(data) != before.st_size:
                raise ValueError('NetBSD installed control changed during its observation')
            contents[member] = data
            inventory[member] = {'sha256': sha256_file(path), 'identity': list(identity), 'mode': modes[member]}
            if inventory[member]['sha256'] != hashlib.sha256(data).hexdigest():
                raise ValueError('NetBSD installed control changed after its observation')
        inspected = inspect_database(contents, audited)
        listing = query(['/usr/sbin/pkg_info', '-K', str(database), '-qL', name])
        paths = listing['stdout'].splitlines()
        if (listing['exit'] != 0 or listing['stderr'] or len(paths) != len(candidate['files'])
                or set(paths) != {'/'+value for value in candidate['files']}):
            raise ValueError('NetBSD native removal file list differs from the complete audited payload')
        info = root.stat()
        registration = {'schema': 1, 'path': str(root), 'device': info.st_dev, 'inode': info.st_ino,
                        'controls': inventory, 'audit': inspected}
        for value in audited['directories']:
            if value == 'usr/pkg/libexec/lurker' or value == 'usr/pkg/share/lurker' or value.startswith(('usr/pkg/libexec/lurker/', 'usr/pkg/share/lurker/')):
                path = root_path('/'+value, True)
                info = path.stat()
                if stat.S_IMODE(info.st_mode) != 0o755:
                    raise ValueError('NetBSD installed private directory has an unsafe mode')
                directories[value] = {'device': info.st_dev, 'inode': info.st_ino, 'mode': 0o755}
    if not (absent or installed):
        raise ValueError('NetBSD native registration and payload have an unresolved partial state')
    return {'schema': 1, 'registered': registered, 'files': observed, 'installed': installed, 'absent': absent,
            'registration': registration, 'directories': directories}
