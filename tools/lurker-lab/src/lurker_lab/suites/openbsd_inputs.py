"""Observe OpenBSD package owners, native runtime files and Perl package tools."""

from pathlib import Path
import platform
import re

from lurker_lab.common.records import sha256_file
from .openbsd_guard import root_path
from .openbsd_metadata import validate_dependencies, validate_wantlibs
from .pkg_inputs import DISPLAY, administrator_file


NATIVE_TOOLS = ('/usr/sbin/pkg_create', '/usr/sbin/pkg_info', '/usr/sbin/pkg_add', '/usr/sbin/pkg_delete', '/usr/bin/perl', '/usr/bin/env')
PERL_ROOTS = ('/usr/libdata/perl5', '/usr/local/libdata/perl5/site_perl')


def relink_input(original, resolved, architecture):
    """Identify the protected stock input for an OpenBSD boot-relinked shared object."""
    if (original != str(resolved) or (original != '/usr/libexec/ld.so'
            and re.fullmatch(r'/usr/lib/lib(?:c|crypto)\.so\.[0-9]+\.[0-9]+', original) is None)):
        return None
    try:
        archive = root_path('/usr/share/relink' + original + '.a', single=True)
    except FileNotFoundError:
        return None
    if not 8 < archive.stat().st_size <= 256 * 1024**2:
        raise ValueError('OpenBSD relink input exceeds its archive bounds')
    with archive.open('rb') as stream:
        if stream.read(8) != b'!<arch>\n':
            raise ValueError('OpenBSD relink input is not an object archive')
    with resolved.open('rb') as stream:
        header = stream.read(20)
    machine = {'amd64': 62, 'arm64': 183}[architecture]
    if (len(header) != 20 or header[:7] != b'\x7fELF\x02\x01\x01'
            or header[16:] != b'\x03\x00' + machine.to_bytes(2, 'little')):
        raise ValueError('OpenBSD relinked runtime has an unexpected ELF type or architecture: ' + original)
    return {'path': str(archive), 'sha256': sha256_file(archive)}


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


def dependency_paths(manifest):
    if manifest.get('os') != 'OpenBSD':
        raise ValueError('OpenBSD dependencies require the verified native stage')
    paths, libraries = {}, {}

    def observe(value, expected=None):
        resolved, actual = administrator_file(value, expected)
        paths[str(value)] = {'path': resolved, 'sha256': actual}

    for binary in manifest['native_dependencies']:
        for dependency in binary['dependencies']:
            if dependency['bundled'] is False:
                observe(dependency['path'], dependency['sha256'])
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


def observe_inputs(case, inputs, identity, manifest):
    if (identity.system != 'OpenBSD' or identity.host_id != 'openbsd' or manifest.get('os') != 'OpenBSD'
            or identity.release != platform.release() or identity.arch != platform.machine() or identity.arch not in {'amd64', 'arm64'}):
        raise ValueError('OpenBSD package input observation requires its observed native platform')
    index = 0
    environment = {'HOME': str(case.work), 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin:/usr/local/sbin'}

    def query(argv):
        nonlocal index
        index += 1
        result = case.operation('openbsd-input-'+str(index), argv, inputs.source, environment, timeout_seconds=30)
        if result['exit'] != 0 or result['retained']:
            case.check('native-package-valid', False, argv=argv, exit_value=result['exit'], duration_ms=result['duration_ms'], log=result['published_log'])
        data = Path(result['log']).read_bytes()
        if len(data) > 1024**2:
            raise ValueError('OpenBSD package input query exceeds its output bound')
        return data.decode('utf-8', errors='strict').strip()

    toolchain = native_toolchain()
    database = root_path('/var/db/pkg', True)
    paths, wantlibs = dependency_paths(manifest)
    dependencies, relink = {}, {}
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
        else:
            archive = relink_input(original, Path(record['path']), identity.arch)
            if archive is not None:
                relink[original] = archive
    validate_dependencies(dependencies)
    if native_toolchain() != toolchain:
        raise ValueError('OpenBSD native package toolchain changed during independent input observation')
    result = {'schema': 2, 'system': 'OpenBSD', 'release': identity.release, 'architecture': identity.arch, 'database': str(database),
              'dependencies': dict(sorted(dependencies.items())), 'wantlibs': wantlibs, 'paths': paths,
              'toolchain': toolchain, 'relink': relink}
    case.add_evidence('native-openbsd-inputs', result)
    return result
