"""Recheck native NetBSD package tools, databases and dependency ownership."""

from pathlib import Path
import platform

from lurker_lab.common.records import sha256_file
from .netbsd_guard import root_path
from lurker_lab.common.formats.netbsd_metadata import validate_dependencies
from lurker_lab.suites.schema import digest, fields


NATIVE_TOOLS = ('/usr/sbin/pkg_admin', '/usr/sbin/pkg_info',
                '/usr/sbin/pkg_add', '/usr/sbin/pkg_delete', '/usr/bin/cksum')


def verify_context(native, query):
    # The caller owns and journals each fixed native query. Do not execute
    # anything selected by a candidate path, environment or package script.
    fields(native, 'schema system release architecture pkgtools_version database refcount_database dependencies paths native_tools')
    validate_dependencies(native['dependencies'])
    # Earlier combined transactions also sealed the builder. Keep checking
    # that digest on recovery without requiring a builder for package QA.
    tools = NATIVE_TOOLS
    if isinstance(native['native_tools'], dict) and '/usr/sbin/pkg_create' in native['native_tools']:
        tools += ('/usr/sbin/pkg_create',)
    if (type(native['schema']) is not int or native['schema'] != 1 or native['system'] != 'NetBSD'
            or platform.system() != 'NetBSD' or native['release'] != platform.release()
            or native['architecture'] not in {'x86_64', 'aarch64'} or not isinstance(native['native_tools'], dict)
            or set(native['native_tools']) != set(tools) or not isinstance(native['paths'], dict)
            or not 1 <= len(native['paths']) <= 10000 or '/usr/pkg/bin/sudo' not in native['paths']):
        raise ValueError('NetBSD native context lacks its complete tools, platform or dependency inventory')

    def check_tools():
        for value in tools:
            if sha256_file(root_path(value)) != digest(native['native_tools'][value]):
                raise ValueError('NetBSD native package tool bytes changed')

    def output(argv):
        root_path(argv[0])
        result = query(argv)
        if result['exit'] != 0 or result['stderr'] or len(result['stdout'].encode()) > 1024**2:
            raise ValueError('NetBSD native context query failed or exceeded its output bound')
        return result['stdout'].strip()

    check_tools()
    configuration = Path('/etc/pkg_install.conf')
    if configuration.exists() or configuration.is_symlink():
        root_path(configuration, single=True)
    database = root_path(native['database'], True)
    refcount = root_path(native['refcount_database'], True)
    if (output(['/usr/sbin/pkg_admin', 'config-var', 'PKG_DBDIR']) != str(database)
            or output(['/usr/sbin/pkg_admin', 'config-var', 'PKG_REFCOUNT_DBDIR']) != str(refcount)
            or output(['/usr/bin/uname', '-p']) != native['architecture']
            or output(['/usr/sbin/pkg_info', '-V']) != native['pkgtools_version']):
        raise ValueError('NetBSD package database, architecture or pkgtools context changed')
    owners = set()
    for original, record in sorted(native['paths'].items()):
        fields(record, 'path sha256 privileged_hash owner')
        if (not isinstance(original, str) or not original.startswith('/') or '\0' in original
                or any(char.isspace() for char in original) or type(record['privileged_hash']) is not bool
                or (record['privileged_hash'] and original != '/usr/pkg/bin/sudo')):
            raise ValueError('NetBSD native dependency path or hash boundary is invalid')
        resolved = root_path(Path(original).resolve(strict=True))
        if str(resolved) != record['path'] or sha256_file(resolved) != digest(record['sha256']):
            raise ValueError('NetBSD native dependency bytes or resolved path changed')
        if original.startswith('/usr/pkg/'):
            validate_dependencies([record['owner']])
            if output(['/usr/sbin/pkg_info', '-K', str(database), '-Fe', original]) != record['owner']:
                raise ValueError('NetBSD native dependency registration changed')
            owners.add(record['owner'])
        elif record['owner'] is not None:
            raise ValueError('NetBSD base-system dependency has an unexpected package owner')
    if sorted(owners) != native['dependencies']:
        raise ValueError('NetBSD native dependency owners differ from the exact candidate dependency set')
    for owner in native['dependencies']:
        if output(['/usr/sbin/pkg_info', '-K', str(database), '-e', owner]) != owner:
            raise ValueError('NetBSD native dependency is no longer registered with its exact identity')
    check_tools()
    return {'schema': 1, 'valid': True, 'database': str(database), 'refcount_database': str(refcount),
            'dependencies': native['dependencies'], 'paths': len(native['paths'])}
