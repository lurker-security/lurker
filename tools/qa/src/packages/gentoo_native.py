"""Fixed native Portage commands and protected repository publication."""

import hashlib
from pathlib import Path
import platform
import re
import stat
import tarfile

from lurker_lab.common.records import sha256_file
from .gentoo_cache import check_distdir, portage_account
from lurker_lab.common.formats.gentoo_metadata import repository_files
from lurker_lab.suites.linux.linux_guard import administrator_python, root_path
from lurker_lab.common.recipes.pkg_inputs import administrator_file


def gentoo_repository(value):
    path_format = r'/[^\x00-\x1f\x7f%]+'
    if not isinstance(value, str) or re.fullmatch(path_format, value) is None:
        raise ValueError('Portage did not report one usable Gentoo repository path')
    path = Path(value).resolve(strict=True)
    if not re.fullmatch(path_format, str(path)) or str(path).strip() != str(path):
        raise ValueError('Portage master repository resolves to an unsupported path')
    uid, _ = portage_account()
    name = path/'profiles/repo_name'
    for directory in (name.parent, path, *path.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, uid} or info.st_mode & 0o022:
            raise ValueError('Portage master repository is writable outside its native owners')
    info = name.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, uid}
            or info.st_mode & 0o022 or not 0 < info.st_size <= 4096 or name.read_text().strip() != 'gentoo'):
        raise ValueError('Portage master repository must have the native gentoo identity')
    return str(path)


def repository_configuration(reference, master):
    reference = Path(reference)
    if (reference.parent != Path('/srv/build/lurker/protected/gentoo-candidates')
            or re.fullmatch('[a-f0-9]{32}', reference.name) is None):
        raise ValueError('Portage repository is outside its fixed candidate namespace')
    master = gentoo_repository(master)
    return ('[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = ' + master + '\nauto-sync = no\n'
            '[lurker-local]\nlocation = ' + str(reference/'repository') + '\nmasters = gentoo\nauto-sync = no\n')


def portage_command(root, reference, tool, arguments, *, master=None):
    root_path(root, True)
    if tool not in {'portageq', 'emerge'} or not isinstance(arguments, list) or any(not isinstance(value, str) or '\0' in value for value in arguments):
        raise ValueError('Portage command requires a fixed native tool and bounded arguments')
    python = administrator_python()
    script = Path('/usr/lib/python-exec') / Path(python).name / tool
    root_path(script)
    root_path('/usr/bin/env')
    # Use native Portage with isolated OS Python. Do not import the tool ZIP,
    # activate the user SDK, or change /etc/portage to make this repository visible.
    environment = {'HOME': str(root), 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC',
                   'ROOT': '/', 'SYSROOT': '/', 'PORTAGE_CONFIGROOT': '/', 'NOCOLOR': 'true',
                   'EMERGE_LOG_DIR': str(root), 'CLEAN_DELAY': '0', 'EMERGE_WARNING_DELAY': '0'}
    if reference is not None:
        reference = Path(reference)
        root_path(reference, True)
        cache = check_distdir(root, reference)
        # Older prepared transactions used this path in their saved native argv.
        environment['PORTAGE_REPOSITORIES'] = repository_configuration(
            reference, '/var/db/repos/gentoo' if master is None else master)
        environment['DISTDIR'] = str(cache/'distfiles')
        environment['PORTAGE_TMPDIR'] = str(cache/'tmp')
        environment['PORTAGE_RO_DISTDIRS'] = str(reference/'distfiles')
        environment['ACCEPT_KEYWORDS'] = '~' + {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]
    return ['/usr/bin/env', '-i', *(name + '=' + value for name, value in sorted(environment.items())),
            python, '-I', '-B', str(script), *arguments]


def selected_packages():
    result = {}
    for name in ('world', 'world_sets'):
        path = Path('/var/lib/portage') / name
        if not path.exists() and not path.is_symlink():
            result[name] = None
            continue
        administrator_file(path)
        before = path.lstat()
        if not path.is_file() or path.is_symlink() or before.st_nlink != 1 or before.st_size > 1024**2:
            raise ValueError('Portage selected-package state is not one bounded administrator file')
        result[name] = {'sha256': sha256_file(path), 'bytes': before.st_size}
        after = path.lstat()
        if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns, before.st_size) != (
                after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns, after.st_size):
            raise ValueError('Portage selected-package state changed during inspection')
    return result


def reference_inventory(reference):
    root_path(reference, True)
    result = {}
    for path in sorted(reference.rglob('*')):
        name = str(path.relative_to(reference))
        if path.is_dir() and not path.is_symlink():
            root_path(path, True)
            result[name] = {'directory': True, 'mode': path.stat().st_mode & 0o7777}
        else:
            root_path(path)
            result[name] = {'sha256': sha256_file(path), 'bytes': path.stat().st_size, 'mode': path.stat().st_mode & 0o7777}
    return result


def seal_repository(reference, package, candidate, inspection):
    import os
    import shutil
    root_path(reference, True)
    root_path(package)
    controls, payload = repository_files(candidate['version'], candidate['source_commit'], candidate['architecture'], candidate['glibc_floor'])
    distfile = inspection['distfile']
    controls['repository/app-crypt/lurker/Manifest'] = ('DIST ' + payload + ' ' + str(distfile['bytes'])
        + ' BLAKE2B ' + distfile['blake2b'] + ' SHA512 ' + distfile['sha512'] + '\n').encode()
    directories = set()
    for name, data in controls.items():
        if hashlib.sha256(data).hexdigest() != inspection['metadata']['control_sha256'][name]:
            raise ValueError('sealed Gentoo control differs from the independent bundle audit')
        path = reference/name
        for parent in reversed(path.parent.parents):
            if parent.is_relative_to(reference) and not parent.exists():
                parent.mkdir(mode=0o755)
                directories.add(parent)
        if not path.parent.exists():
            path.parent.mkdir(mode=0o755)
            directories.add(path.parent)
        root_path(path.parent, True)
        with path.open('xb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        path.chmod(0o444)
        root_path(path)
    destination = reference/'distfiles'
    destination.mkdir(mode=0o755)
    directories.add(destination)
    distpath = destination/payload
    with tarfile.open(package, 'r:gz') as archive:
        member = archive.getmember('distfiles/' + payload)
        if not member.isfile() or member.size != distfile['bytes']:
            raise ValueError('protected Gentoo distfile changed before repository publication')
        with archive.extractfile(member) as incoming, distpath.open('xb') as outgoing:
            shutil.copyfileobj(incoming, outgoing, 1024**2)
            outgoing.flush()
            os.fsync(outgoing.fileno())
    distpath.chmod(0o444)
    root_path(distpath)
    if sha256_file(distpath) != distfile['sha256']:
        raise ValueError('sealed Gentoo distfile differs from its independently audited bytes')
    for path in sorted(directories | {reference}, reverse=True):
        root_path(path, True)
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    return reference_inventory(reference)
