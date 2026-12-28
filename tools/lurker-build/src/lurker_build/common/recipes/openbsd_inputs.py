"""Observe OpenBSD package owners, native runtime files and Perl package tools."""

import inspect
from pathlib import Path
import platform
import re

from lurker_build.common.records import sha256_file
from lurker_build.common.records import load_json
from lurker_build.common.mount_paths import open_mount_directory
from lurker_build.common.openbsd_guard import administrator_python, root_path
from lurker_build.common.formats.openbsd_metadata import validate_dependencies, validate_wantlibs
from lurker_build.common.recipes.pkg_inputs import DISPLAY, administrator_file


NATIVE_TOOLS = ('/usr/sbin/pkg_create', '/usr/sbin/pkg_info', '/usr/sbin/pkg_add', '/usr/sbin/pkg_delete', '/usr/bin/perl', '/usr/bin/env')
PERL_ROOTS = ('/usr/libdata/perl5', '/usr/local/libdata/perl5/site_perl')


def boot_relinked_path(path):
    return path == '/usr/libexec/ld.so' or re.fullmatch(r'/usr/lib/lib(?:c|crypto)\.so\.[0-9]+\.[0-9]+', path) is not None


def stock_relink_archive(original):
    import pwd
    import stat

    archive = root_path('/usr/share/relink', True)
    relative = Path(original[1:] + '.a')
    for index, part in enumerate(relative.parts):
        archive /= part
        info = archive.lstat()
        directory = index < len(relative.parts) - 1
        # The OpenBSD base set gives this one parent to its build account.
        if (index == 0 and part == 'usr' and info.st_mode == stat.S_IFDIR | 0o770
                and info.st_uid == pwd.getpwnam('build').pw_uid and info.st_gid == 0):
            continue
        expected_type = stat.S_ISDIR if directory else stat.S_ISREG
        if (info.st_uid != 0 or info.st_mode & 0o022 or not expected_type(info.st_mode)
                or (not directory and info.st_nlink != 1)):
            raise ValueError('OpenBSD relink input has an unexpected owner, mode or link')
    return archive, info


def relink_input(original, resolved, architecture):
    """Identify the protected stock input for an OpenBSD boot-relinked shared object."""
    import hashlib
    import os

    if original != str(resolved) or not boot_relinked_path(original):
        return None
    try:
        archive, original_archive = stock_relink_archive(original)
    except FileNotFoundError:
        return None
    if not 8 < original_archive.st_size <= 256 * 1024**2:
        raise ValueError('OpenBSD relink input exceeds its archive bounds')
    parent = open_mount_directory(str(archive.parent))
    try:
        fd = os.open(archive.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            if os.fstat(stream.fileno()) != original_archive:
                raise ValueError('OpenBSD relink input changed before reading')
            if stream.read(8) != b'!<arch>\n':
                raise ValueError('OpenBSD relink input is not an object archive')
            stream.seek(0)
            archive_digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    finally:
        os.close(parent)
    with resolved.open('rb') as stream:
        header = stream.read(20)
    machine = {'amd64': 62, 'arm64': 183}[architecture]
    if (len(header) != 20 or header[:7] != b'\x7fELF\x02\x01\x01'
            or header[16:] != b'\x03\x00' + machine.to_bytes(2, 'little')):
        raise ValueError('OpenBSD relinked runtime has an unexpected ELF type or architecture: ' + original)
    return {'path': str(archive), 'sha256': archive_digest}


def administrator_relink_sources():
    functions = (root_path, open_mount_directory, boot_relinked_path, stock_relink_archive, relink_input)
    code = 'import hashlib,json,os,platform,re,sys\nfrom pathlib import Path\n'
    code += '\n'.join(inspect.getsource(function) for function in functions)
    return code + '''
if platform.system() != 'OpenBSD' or os.geteuid() != 0:
    raise ValueError('OpenBSD relink input observation requires its native administrator')
paths = sys.argv[1:]
if not 1 <= len(paths) <= 32 or len(set(paths)) != len(paths) or not all(map(boot_relinked_path, paths)):
    raise ValueError('OpenBSD relink input observation requires its declared base runtime paths')
observed = {path: relink_input(path, root_path(path), platform.machine()) for path in paths}
print(json.dumps({path: archive for path, archive in observed.items() if archive is not None}, sort_keys=True))
'''


def native_toolchain():
    if platform.system() != 'OpenBSD':
        raise ValueError('OpenBSD package tool observation requires its native host')
    files, directories, size = {}, [], 0
    for value in NATIVE_TOOLS:
        path = root_path(value)
        if not path.stat().st_mode & 0o111:
            raise ValueError('OpenBSD native package tool is not executable')
        files[value] = sha256_file(path)
    # Native package tools are OS Perl programs. Bind their complete protected
    # module search trees, including native architecture and site modules.
    for value in PERL_ROOTS:
        root = root_path(value, True)
        directories.append(str(root))
        for path in sorted(root.rglob('*')):
            if len(files)+len(directories) >= 10000:
                raise ValueError('OpenBSD native Perl toolchain exceeds its inventory bound')
            if path.is_dir():
                directories.append(str(root_path(path, True)))
            else:
                path = root_path(path)
                size += path.stat().st_size
                if size > 256*1024**2:
                    raise ValueError('OpenBSD native Perl toolchain exceeds its byte bound')
                files[str(path)] = sha256_file(path)
    return {'files': files, 'directories': sorted(directories)}


def dependency_paths(manifest, *, relink_paths=()):
    if manifest.get('os') != 'OpenBSD':
        raise ValueError('OpenBSD dependencies require the verified native stage')
    paths, libraries = {}, {}

    def observe(value, expected=None):
        resolved, actual = administrator_file(value, expected)
        paths[str(value)] = {'path': resolved, 'sha256': actual}

    for binary in manifest['native_dependencies']:
        for dependency in binary['dependencies']:
            if dependency['bundled'] is False:
                path = dependency['path']
                expected = None if path in relink_paths and boot_relinked_path(path) else dependency['sha256']
                observe(path, expected)
                libraries[dependency['path']] = dependency['name']
    for value in manifest['host_tools'].values():
        observe(value)
    for library in DISPLAY:
        candidates = [path for root in ('/usr/X11R6/lib', '/usr/local/lib')
                      for path in sorted(Path(root).glob('lib'+library+'.so.*')) if path.is_file()]
        if not candidates:
            raise ValueError('native OpenBSD desktop library is unavailable: '+library)
        path = candidates[0].resolve(strict=True)
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                raise ValueError('native OpenBSD desktop dependency is not ELF')
        observe(path)
        libraries[str(path)] = path.name
    observe('/usr/local/bin/sudo')
    wantlibs = set()
    for value in libraries.values():
        if not isinstance(value, str):
            raise ValueError('OpenBSD staged library has a malformed native name')
        match = re.fullmatch(r'lib(.+)\.so\.([0-9]+\.[0-9]+)', value)
        if match:
            wantlibs.add('.'.join(match.groups()))
    return paths, validate_wantlibs(sorted(wantlibs))


def observe_inputs(case, inputs, identity, manifest, *, recorded_relink=None):
    if (identity.system != 'OpenBSD' or identity.host_id != 'openbsd' or manifest.get('os') != 'OpenBSD'
            or identity.release != platform.release() or identity.arch != platform.machine() or identity.arch not in {'amd64', 'arm64'}):
        raise ValueError('OpenBSD package input observation requires its observed native platform')
    index = 0
    environment = {'HOME': str(case.work), 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin:/usr/local/sbin'}

    def observe(label, argv):
        result = case.operation(label, argv, inputs.source, environment, timeout_seconds=30)
        if result['exit'] != 0 or result['retained']:
            case.check('native-package-valid', False, argv=argv, exit_value=result['exit'], duration_ms=result['duration_ms'], log=result['published_log'])
        data = Path(result['log']).read_bytes()
        if len(data) > 1024**2:
            raise ValueError('OpenBSD package input query exceeds its output bound')
        return data.decode('utf-8', errors='strict').strip()

    def query(argv):
        nonlocal index
        index += 1
        return observe('openbsd-input-'+str(index), argv)

    toolchain = native_toolchain()
    database = root_path('/var/db/pkg', True)
    paths, wantlibs = dependency_paths(manifest, relink_paths=recorded_relink or ())
    dependencies = {}
    for original, record in sorted(paths.items()):
        record['owner'], record['pkgpath'] = None, None
        if original.startswith('/usr/local/'):
            owner = query(['/usr/sbin/pkg_info', '-q', '-E', original])
            match = re.fullmatch(r'([A-Za-z0-9][A-Za-z0-9_+.-]*)-[0-9][A-Za-z0-9._+-]*', owner)
            if match is None:
                raise ValueError('OpenBSD dependency does not have one exact native package owner')
            pkgpath = query(['/usr/sbin/pkg_info', '-q', '-P', owner])
            dependency = [match[1]+'-*', owner]
            validate_dependencies({pkgpath: dependency})
            if pkgpath in dependencies and dependencies[pkgpath] != dependency:
                raise ValueError('OpenBSD native package path has conflicting dependency identities')
            dependencies[pkgpath] = dependency
            record.update(owner=owner, pkgpath=pkgpath)
    relink = {}
    relink_paths = [path for path, record in paths.items() if boot_relinked_path(path) and path == record['path']]
    if relink_paths:
        argv = [identity.sudo, '-n', '--', administrator_python(), '-I', '-S', '-B', '-c',
                administrator_relink_sources(), *sorted(relink_paths)]
        relink = load_json(observe('openbsd-relink-inputs', argv).encode())
        if not isinstance(relink, dict) or not relink.keys() <= set(relink_paths):
            raise ValueError('OpenBSD relink input observation returned unrequested paths')
    if recorded_relink is not None and relink != recorded_relink:
        raise ValueError('OpenBSD boot relink inputs differ from the assigned release')
    validate_dependencies(dependencies)
    if native_toolchain() != toolchain:
        raise ValueError('OpenBSD native package toolchain changed during independent input observation')
    result = {'schema': 2, 'system': 'OpenBSD', 'release': identity.release, 'architecture': identity.arch, 'database': str(database),
              'dependencies': dict(sorted(dependencies.items())), 'wantlibs': wantlibs, 'paths': paths,
              'toolchain': toolchain, 'relink': relink}
    case.add_evidence('native-openbsd-inputs', result)
    return result
