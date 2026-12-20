"""Recheck OpenBSD runtime owners and native package-tool bytes before mutation."""

from pathlib import Path
import platform

from lurker_lab.common.records import sha256_file
from lurker_lab.common.openbsd_guard import root_path
from lurker_lab.common.recipes.openbsd_inputs import native_toolchain, relink_input
from lurker_lab.common.formats.openbsd_metadata import validate_dependencies, validate_wantlibs
from lurker_lab.suites.schema import digest, fields


def verify_context(native, query):
    names = 'schema system release architecture database dependencies wantlibs paths toolchain'
    schema = native.get('schema') if isinstance(native, dict) else None
    fields(native, names + ' relink' if schema == 2 else names)
    validate_dependencies(native['dependencies'])
    validate_wantlibs(native['wantlibs'])
    if (type(schema) is not int or schema not in {1, 2} or native['system'] != 'OpenBSD'
            or platform.system() != 'OpenBSD' or native['release'] != platform.release() or native['architecture'] != platform.machine()
            or native['architecture'] not in {'amd64', 'arm64'} or native['database'] != '/var/db/pkg'
            or not isinstance(native['paths'], dict) or not 1 <= len(native['paths']) <= 10000 or '/usr/local/bin/sudo' not in native['paths']):
        raise ValueError('OpenBSD native context lacks its complete platform, database or runtime inventory')
    relink = native.get('relink', {})
    if not isinstance(relink, dict) or not relink.keys() <= native['paths'].keys():
        raise ValueError('OpenBSD relink inputs differ from the recorded native runtime inventory')
    root_path(native['database'], True)
    for value in ('/etc/pkg.conf', '/etc/installurl'):
        path = Path(value)
        if path.exists() or path.is_symlink():
            root_path(path, single=True)
    if native_toolchain() != native['toolchain']:
        raise ValueError('OpenBSD native package interpreter or module inventory changed')

    def output(argv):
        root_path(argv[0])
        result = query(argv)
        if result['exit'] != 0 or result['stderr'] or len(result['stdout'].encode()) > 1024**2:
            raise ValueError('OpenBSD native dependency query failed or exceeded its output bound')
        return result['stdout'].strip()

    observed, relinked_runtime = {}, {}
    for original, record in sorted(native['paths'].items()):
        fields(record, 'path sha256 owner pkgpath')
        if not isinstance(original, str) or not original.startswith('/') or '\0' in original or any(char.isspace() for char in original):
            raise ValueError('OpenBSD native dependency path is invalid or ambiguous')
        resolved = root_path(Path(original).resolve(strict=True))
        if str(resolved) != record['path']:
            raise ValueError(f'OpenBSD native runtime bytes or resolved path changed: {original}')
        recorded_sha256 = digest(record['sha256'])
        current_sha256 = sha256_file(resolved)
        if original in relink:
            archive = fields(relink[original], 'path sha256')
            digest(archive['sha256'])
            if relink_input(original, resolved, native['architecture']) != archive:
                raise ValueError(f'OpenBSD native relink input changed or is unavailable: {original}')
            relinked_runtime[original] = {'sha256': current_sha256, 'input_sha256': archive['sha256']}
        elif current_sha256 != recorded_sha256:
            raise ValueError(f'OpenBSD native runtime bytes or resolved path changed: {original}')
        if original.startswith('/usr/local/'):
            pkgpath, owner = record['pkgpath'], record['owner']
            if (pkgpath not in native['dependencies'] or native['dependencies'][pkgpath][1] != owner
                    or output(['/usr/sbin/pkg_info', '-q', '-E', original]) != owner
                    or output(['/usr/sbin/pkg_info', '-q', '-P', owner]) != pkgpath):
                raise ValueError('OpenBSD runtime package owner or package path changed')
            observed[pkgpath] = native['dependencies'][pkgpath]
        elif record['owner'] is not None or record['pkgpath'] is not None:
            raise ValueError('OpenBSD base runtime file has an unexpected package owner')
    if observed != native['dependencies']:
        raise ValueError('OpenBSD native package dependencies differ from the complete observed owner set')
    for pattern, owner in native['dependencies'].values():
        if output(['/usr/sbin/pkg_info', '-q', '-e', owner]) != '':
            raise ValueError('OpenBSD exact native dependency registration has unexpected output')
    if native_toolchain() != native['toolchain']:
        raise ValueError('OpenBSD native package toolchain changed during context verification')
    result = {'schema': 1, 'valid': True, 'database': native['database'], 'dependencies': native['dependencies'],
              'wantlibs': native['wantlibs'], 'paths': len(native['paths']), 'tool_files': len(native['toolchain']['files'])}
    if schema == 2:
        result['relinked_runtime'] = relinked_runtime
    return result
