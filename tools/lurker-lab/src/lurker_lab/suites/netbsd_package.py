"""Inspect NetBSD package bytes and packing instructions without extraction."""

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import tarfile

from lurker_lab.common.records import atomic_json, sha256_file
from .bsd_payload import validate_bsd_files
from .bundles import load_json
from .netbsd_metadata import PREFIX, inspect_build_info, inspect_plist, validate_dependencies
from .schema import digest, evidence_path, fields
from .unix_stage import resolve_link


CONTROLS = {'+CONTENTS': 0o644, '+BUILD_INFO': 0o644, '+COMMENT': 0o444, '+DESC': 0o444}


def archive_inventory(package, expected_files):
    validate_bsd_files(expected_files, PREFIX)
    members, files, controls, native_md5, total, encoded_end = {}, {}, {}, {}, 0, 0
    with tarfile.open(package, 'r:gz') as source:
        for member in source:
            name = evidence_path(member.name)
            if (name in controls or PREFIX + name in members or not (member.isfile() or member.issym())
                    or member.uid != 0 or member.gid != 0 or member.uname != 'root' or member.gname != 'wheel'
                    or member.mode & 0o7000 or member.sparse is not None or not 0 <= member.size <= 1024**3
                    or not 0 <= member.mtime < 2**63
                    or set(member.pax_headers) - {'hdrcharset', 'path', 'linkpath', 'mtime', 'atime', 'ctime'}
                    or member.pax_headers.get('hdrcharset', 'BINARY') != 'BINARY'
                    or member.pax_headers.get('path', member.name) != member.name
                    or member.pax_headers.get('linkpath', member.linkname) != member.linkname):
                raise ValueError('NetBSD archive has duplicate, special, unsafe or oversized member metadata')
            for key in ('mtime', 'atime', 'ctime'):
                if key in member.pax_headers and re.fullmatch(r'[0-9]{1,19}(?:\.[0-9]{1,9})?', member.pax_headers[key]) is None:
                    raise ValueError('NetBSD archive has an invalid extended timestamp')
            total += member.size
            encoded_end = member.offset_data + ((member.size + 511) // 512) * 512
            if total > 8 * 1024**3 or len(members) >= 250000:
                raise ValueError('NetBSD expanded archive exceeds its inventory limit')
            if name in CONTROLS:
                if not member.isfile() or member.mode != CONTROLS[name] or member.size > (32 * 1024**2 if name == '+CONTENTS' else 1024**2):
                    raise ValueError('NetBSD package control has an invalid type, mode or byte count')
                with source.extractfile(member) as stream:
                    controls[name] = stream.read()
                if len(controls[name]) != member.size:
                    raise ValueError('NetBSD package control is truncated')
                continue
            rooted = PREFIX + name
            if name.startswith('+') or rooted not in expected_files:
                raise ValueError('NetBSD archive contains unplanned controls or payload paths')
            members[rooted] = member
            if member.issym():
                if member.mode not in {0o755, 0o777} or member.size != 0:
                    raise ValueError('NetBSD payload link has unsafe permissions or content')
                files[rooted] = {'symlink': member.linkname}
            else:
                executable = bool(member.mode & 0o111)
                if member.mode != (0o755 if executable else 0o644):
                    raise ValueError('NetBSD payload file has unsafe permissions')
                sha, md5, count = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
                with source.extractfile(member) as stream:
                    for block in iter(lambda: stream.read(1024**2), b''):
                        sha.update(block)
                        md5.update(block)
                        count += len(block)
                if count != member.size:
                    raise ValueError('NetBSD payload file is truncated')
                files[rooted] = {'sha256': sha.hexdigest(), 'executable': executable}
                native_md5[rooted] = md5.hexdigest()
        # Read the complete gzip stream. A second archive or hidden trailing
        # header must not be accepted by a different native archive reader.
        source.fileobj.seek(encoded_end)
        padding = 0
        for block in iter(lambda: source.fileobj.read(1024**2), b''):
            padding += len(block)
            if any(block) or padding > 1024**2:
                raise ValueError('NetBSD archive has nonzero or excessive trailing data')
        if padding < 1024:
            raise ValueError('NetBSD archive omits its complete tar end records')
    if set(controls) != set(CONTROLS) or files != expected_files:
        raise ValueError('NetBSD archive control set or payload differs from the verified staging inputs')
    complete = dict(members)
    directories = set()
    for name in members:
        for parent in PurePosixPath(name).parents:
            if str(parent) == '.':
                continue
            if str(parent) in members:
                raise ValueError('NetBSD payload has a nondirectory ancestor')
            directory = tarfile.TarInfo(str(parent))
            directory.type = tarfile.DIRTYPE
            complete[str(parent)] = directory
            if str(parent).startswith(PREFIX):
                directories.add(str(parent))
    for name, member in members.items():
        if member.issym() and not resolve_link(name, complete).startswith(PREFIX):
            raise ValueError('NetBSD payload link leaves its native payload prefix')
    return {'files': files, 'controls': controls, 'native_md5': native_md5, 'directories': sorted(directories),
            'control_sha256': {name: hashlib.sha256(value).hexdigest() for name, value in sorted(controls.items())}}


def inspect_netbsd(package, expected_sha256, files, version, release, architecture, pkgtools_version, dependencies):
    actual_arch = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(platform.machine(), platform.machine())
    if platform.system() != 'NetBSD' or platform.release() != release or actual_arch != architecture:
        raise ValueError('NetBSD package inspection requires its observed native release and architecture')
    validate_dependencies(dependencies)
    package = Path(package)
    before = package.lstat()
    if (not package.is_absolute() or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 < before.st_size <= 8 * 1024**3 or sha256_file(package) != digest(expected_sha256)):
        raise ValueError('NetBSD candidate is not one bounded SHA-256-bound regular package')
    actual = archive_inventory(package, files)
    build = inspect_build_info(actual['controls']['+BUILD_INFO'], release, architecture, pkgtools_version)
    plist = inspect_plist(actual['controls']['+CONTENTS'], files, version, dependencies, actual['native_md5'])
    description = actual['controls']['+DESC']
    if (actual['controls']['+COMMENT'] != b'Encrypted storage manager' or not description
            or b'\0' in description or b'\r' in description):
        raise ValueError('NetBSD package description controls are invalid')
    description.decode('utf-8', errors='strict')
    after = package.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or sha256_file(package) != expected_sha256:
        raise ValueError('NetBSD package changed during its independent inspection')
    return {'schema': 1, 'valid': True, 'sha256': expected_sha256, 'bytes': before.st_size, 'version': version,
            'release': release, 'architecture': architecture, 'pkgtools_version': pkgtools_version, 'dependencies': dependencies,
            'files': files, 'directories': actual['directories'], 'native_md5': actual['native_md5'],
            'control_sha256': actual['control_sha256'], 'build_info': build, 'plist': plist, 'scripts_absent': True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error('inspection output must be a new file')
    try:
        if args.request.stat().st_size > 16 * 1024**2:
            raise ValueError('NetBSD package inspection request exceeds its bounded protocol')
        request = load_json(args.request.read_bytes())
        fields(request, 'package sha256 files version release architecture pkgtools_version dependencies')
        result = inspect_netbsd(request['package'], request['sha256'], request['files'], request['version'], request['release'],
                                request['architecture'], request['pkgtools_version'], request['dependencies'])
        code = 0
    except (OSError, ValueError, TypeError, KeyError, EOFError, tarfile.TarError) as error:
        result, code = {'schema': 1, 'valid': False, 'error': str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
