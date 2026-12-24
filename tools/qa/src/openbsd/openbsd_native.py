"""Build fixed OpenBSD package commands with a private, local-only context."""

from pathlib import Path
import re
import stat

from lurker_lab.common.openbsd_guard import root_path
from lurker_lab.suites.bsd.bsd_directories import retire_private_directories


def package_command(transaction, action, version):
    if (not isinstance(transaction, str) or re.fullmatch('[a-f0-9]{32}', transaction) is None
            or action not in {'install', 'remove'} or not isinstance(version, str) or len(version) > 100
            or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None):
        raise ValueError('OpenBSD native package command has an invalid action or identity')
    root = root_path('/srv/build/lurker/protected/lab/openbsd-transactions/'+transaction, True)
    temporary = root_path(root/'tmp', True)
    if stat.S_IMODE(temporary.stat().st_mode) != 0o700:
        raise ValueError('OpenBSD package temporary directory is not private')
    reference = root_path('/srv/build/lurker/protected/openbsd-candidates/'+transaction, True)
    package = root_path(reference/('lurker-'+version+'.tgz'), single=True)
    root_path('/var/db/pkg', True)
    # Defined local paths prevent the installurl fallback. These settings apply
    # only to this command. No native trust, repository or package policy changes.
    environment = [str(root_path('/usr/bin/env')), '-i', 'HOME='+str(root),
                   'PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin',
                   'LANG=C', 'LC_ALL=C', 'TZ=UTC', 'PKG_DBDIR=/var/db/pkg',
                   'PKG_PATH='+str(reference), 'TRUSTED_PKG_PATH=', 'PKG_TMPDIR='+str(temporary)]
    if action == 'install':
        return environment+[str(root_path('/usr/sbin/pkg_add')), '-a', '-I', '-D', 'unsigned', str(package)]
    return environment+[str(root_path('/usr/sbin/pkg_delete')), '-I', 'lurker-'+version]


def retire_directories(directories, database, query):
    if database != '/var/db/pkg':
        raise ValueError('OpenBSD retirement requires the fixed native package database')
    database = root_path(database, True)
    registered = query(['/usr/sbin/pkg_info', '-q', '-e', 'lurker-*'])
    if (registered != {'exit': 1, 'stdout': '', 'stderr': ''}
            or any(database.glob('lurker-*')) or any(database.glob('partial-lurker-*'))):
        raise ValueError('OpenBSD registration must be absent before retiring owned empty directories')
    return retire_private_directories(directories, 'usr/local', root_path)
