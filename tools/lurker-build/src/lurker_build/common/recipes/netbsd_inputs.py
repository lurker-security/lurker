"""Observe NetBSD package ownership and native dependency bytes independently."""

from pathlib import Path
import re

from lurker_build.common.formats.netbsd_metadata import validate_dependencies
from lurker_build.common.recipes.pkg_inputs import DISPLAY, administrator_file


def administrator_directory(value):
    path = Path(value)
    if not path.is_absolute():
        raise ValueError('native package database path must be absolute')
    path = path.resolve(strict=True)
    if not path.is_dir() or any(entry.stat().st_uid != 0 or entry.stat().st_mode & 0o022 for entry in (path, *path.parents)):
        raise ValueError('native package database is not an administrator-controlled directory')
    return str(path)


def dependency_paths(manifest):
    if manifest.get('os') != 'NetBSD':
        raise ValueError('NetBSD dependencies require the independently verified native stage')
    paths = {}

    def observe(value, expected=None):
        privileged = False
        try:
            path, sha = administrator_file(value, expected)
        except PermissionError:
            # pkgsrc sudo can have mode 04511. Its executable identity remains
            # visible to the login user; only this fixed OS file gets a root hash.
            path = str(Path(value).resolve(strict=True))
            if expected is not None or path != '/usr/pkg/bin/sudo':
                raise
            sha, privileged = None, True
        paths[str(value)] = {'path': path, 'sha256': sha, 'privileged_hash': privileged}

    for binary in manifest['native_dependencies']:
        for dependency in binary['dependencies']:
            if dependency['bundled'] is False:
                observe(dependency['path'], dependency['sha256'])
    for value in manifest['host_tools'].values():
        observe(value)
    for library in DISPLAY:
        candidates = [path for root in ('/usr/X11R7/lib', '/usr/pkg/lib')
                      for path in sorted(Path(root).glob('lib' + library + '.so.*')) if path.is_file()]
        if not candidates:
            raise ValueError('native NetBSD desktop library is unavailable: ' + library)
        path = candidates[0].resolve(strict=True)
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                raise ValueError('native NetBSD desktop dependency is not ELF')
        observe(path)
    observe('/usr/pkg/bin/sudo')
    return paths


def observe_inputs(case, inputs, identity, manifest):
    if identity.system != 'NetBSD' or identity.host_id != 'netbsd' or manifest.get('os') != 'NetBSD':
        raise ValueError('NetBSD package input observation requires its native host')
    index = 0
    # The command adapter supplies the fixed locale and UTC timezone itself.
    environment = {'HOME': str(case.work), 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin:/usr/pkg/bin:/usr/pkg/sbin'}

    def query(argv):
        nonlocal index
        index += 1
        result = case.operation('netbsd-input-' + str(index), argv, inputs.source, environment, timeout_seconds=30)
        if result['exit'] != 0 or result['retained']:
            case.check('native-package-valid', False, argv=argv, exit_value=result['exit'],
                       duration_ms=result['duration_ms'], log=result['published_log'])
        data = Path(result['log']).read_bytes()
        if len(data) > 1024**2:
            raise ValueError('NetBSD native package input observation exceeds its byte limit')
        return data.decode('utf-8', errors='strict').strip()

    native_tools = {name: administrator_file(name)[1] for name in (
        '/usr/sbin/pkg_admin', '/usr/sbin/pkg_info', '/usr/sbin/pkg_create', '/usr/sbin/pkg_add', '/usr/sbin/pkg_delete', '/usr/bin/cksum')}
    database = administrator_directory(query(['/usr/sbin/pkg_admin', 'config-var', 'PKG_DBDIR']))
    refcount = administrator_directory(query(['/usr/sbin/pkg_admin', 'config-var', 'PKG_REFCOUNT_DBDIR']))
    architecture = query(['/usr/bin/uname', '-p'])
    version = query(['/usr/sbin/pkg_create', '-V'])
    if architecture not in {'x86_64', 'aarch64'} or re.fullmatch('[0-9]{8}', version) is None:
        raise ValueError('NetBSD native architecture or pkgtools version is malformed')
    paths = dependency_paths(manifest)
    dependencies = set()
    for name, record in sorted(paths.items()):
        if record['privileged_hash']:
            if record['path'] != '/usr/pkg/bin/sudo' or identity.sudo != '/usr/pkg/bin/sudo':
                raise ValueError('NetBSD privileged hash is outside its fixed native sudo file')
            value = query(['/usr/pkg/bin/sudo', '-n', '/usr/bin/cksum', '-a', 'sha256', '/usr/pkg/bin/sudo'])
            match = re.fullmatch(r'SHA256 \(/usr/pkg/bin/sudo\) = ([a-f0-9]{64})', value)
            if match is None:
                raise ValueError('NetBSD native sudo hash has an invalid fixed output format')
            record['sha256'] = match[1]
        record['owner'] = None
        if name.startswith('/usr/pkg/'):
            owner = query(['/usr/sbin/pkg_info', '-K', database, '-Fe', name])
            validate_dependencies([owner])
            record['owner'] = owner
            dependencies.add(owner)
    if (administrator_directory(query(['/usr/sbin/pkg_admin', 'config-var', 'PKG_DBDIR'])) != database
            or administrator_directory(query(['/usr/sbin/pkg_admin', 'config-var', 'PKG_REFCOUNT_DBDIR'])) != refcount):
        raise ValueError('NetBSD native package database configuration changed during observation')
    for path, expected in native_tools.items():
        administrator_file(path, expected)
    result = {'schema': 1, 'system': 'NetBSD', 'release': identity.release, 'architecture': architecture, 'pkgtools_version': version,
              'database': database, 'refcount_database': refcount, 'dependencies': sorted(dependencies), 'paths': paths, 'native_tools': native_tools}
    case.add_evidence('native-netbsd-inputs', result)
    return result
