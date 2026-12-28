"""Inspect one native RPM with independent header and payload inventories."""

import argparse
from pathlib import Path, PurePosixPath
import platform
import re
import stat

from lurker_build.common.records import atomic_json, sha256_file
from lurker_build.common.records import load_json
from .cpio import inspect_newc
from .linux_payload import validate_files
from lurker_build.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_build.common.recipes.pkg_inputs import administrator_file
from .rpm_headers import DEPENDENCIES, HEADER_QUERY, REQUIRES_QUERY, dependency_inventory, header_inventory
from lurker_build.common.validation import digest, fields


RPM_DB = '/usr/lib/sysimage/rpm'
RPM = '/usr/bin/rpm'
RPM2CPIO = '/usr/bin/rpm2cpio'
RPM_MACROS = '/usr/lib/rpm/macros'
RPM_RC = '/usr/lib/rpm/rpmrc'


def inspect_rpm(package, expected_sha256, files, version, architecture, distribution, glibc_floor, journal):
    if platform.system() != 'Linux' or platform.machine() != architecture or distribution not in DEPENDENCIES:
        raise ValueError('RPM inspection requires its native Linux architecture and distribution')
    entries = [line[3:].strip().strip('"') for line in Path('/etc/os-release').read_text().splitlines() if line.startswith('ID=')]
    if entries != [distribution] or not isinstance(version, str) or re.fullmatch(r'[0-9][0-9A-Za-z.+~^]*', version) is None:
        raise ValueError('RPM inspection differs from its native distribution or planned version')
    validate_files(files)
    package = Path(package)
    info = package.lstat()
    if (not package.is_absolute() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 8 * 1024**3
            or sha256_file(package) != digest(expected_sha256)):
        raise ValueError('RPM candidate is not one bounded SHA-256-bound regular file')
    for binary in (RPM, RPM2CPIO, RPM_MACROS, RPM_RC):
        administrator_file(binary)
    journal = Path(journal)
    journal.mkdir(mode=0o700)
    query_prefix = [RPM, '--rcfile', RPM_RC, '--macros', RPM_MACROS, '-qp', '--qf']
    header = native_query(journal, 'headers', [*query_prefix, HEADER_QUERY, str(package)], timeout=600, limit=64 * 1024**2)
    dependencies = native_query(journal, 'dependencies', [*query_prefix, REQUIRES_QUERY, str(package)], timeout=600, limit=1024**2)
    for observation in (header, dependencies):
        if observation['exit'] != 0 or observation['stderr']['bytes']:
            raise ValueError('native RPM header observation failed or produced a diagnostic')
    meta = header_inventory(Path(header['stdout']['path']).read_text(), files, version, architecture)
    requires = dependency_inventory(Path(dependencies['stdout']['path']).read_text(), distribution, glibc_floor)
    payload = native_query(journal, 'payload', [RPM2CPIO, str(package)], timeout=600)
    if payload['exit'] != 0 or payload['stderr']['bytes']:
        raise ValueError('native RPM payload observation failed or produced a diagnostic')
    with Path(payload['stdout']['path']).open('rb') as stream:
        actual = inspect_newc(stream)
    directories = {str(parent) for name in files for parent in PurePosixPath(name).parents if str(parent) != '.'}
    if (actual['files'] != files or not set(actual['directories']) <= directories
            or meta['directories'] != actual['directories']):
        raise ValueError('native RPM CPIO payload differs from its header or verified staging inventory')
    after = package.lstat()
    if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or sha256_file(package) != expected_sha256:
        raise ValueError('native RPM changed during its independent inspection')
    return {'schema': 1, 'valid': True, 'sha256': expected_sha256, 'bytes': info.st_size, 'version': version,
            'architecture': architecture, 'distribution': distribution, 'files': files,
            'identity': meta['identity'], 'dependencies': requires, 'hooks_absent': True, 'payload_bytes': actual['bytes']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error('inspection output must be a new file')
    try:
        if args.request.stat().st_size > 2 * 1024**2:
            raise ValueError('native RPM request exceeds its bounded protocol')
        request = load_json(args.request.read_bytes())
        fields(request, 'package sha256 files version architecture distribution glibc_floor journal')
        result = inspect_rpm(request['package'], request['sha256'], request['files'], request['version'], request['architecture'],
                             request['distribution'], request['glibc_floor'], request['journal'])
        code = 0
    except NativeProbeTimeout as error:
        result, code = {'schema': 1, 'valid': False, 'timed_out': True, 'retained': error.activity}, 124
    except (OSError, ValueError, TypeError, KeyError) as error:
        result, code = {'schema': 1, 'valid': False, 'error': str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
