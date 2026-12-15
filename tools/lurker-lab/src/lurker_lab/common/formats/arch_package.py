"""Audit native Arch package bytes, metadata and mtree without extraction."""

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import platform
import stat
import tarfile

from lurker_lab.common.records import atomic_json, sha256_file
from .arch_metadata import inspect_metadata
from .arch_mtree import inspect_mtree
from lurker_lab.common.records import load_json
from .linux_payload import PUBLIC, validate_files
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.common.validation import digest, evidence_path, fields
from lurker_lab.common.formats.unix_stage import resolve_link


CONTROLS = {'.PKGINFO', '.BUILDINFO', '.MTREE'}
DIRECTORIES = {'usr', 'usr/bin', 'usr/lib', 'usr/lib/lurker', 'usr/share', 'usr/share/applications', 'usr/share/pixmaps'}
ZSTD = '/usr/bin/zstd'


def archive_inventory(path, expected_files):
    validate_files(expected_files)
    members, files, controls, tree, total, payload_bytes = {}, {}, {}, {}, 0, 0
    with tarfile.open(path, 'r:') as source:
        for member in source:
            name = evidence_path(member.name[2:] if member.name.startswith('./') else member.name)
            if (name in members or len(members) >= 250000 or not (member.isfile() or member.isdir() or member.issym())
                    or member.uid != 0 or member.gid != 0 or member.mode & 0o7000 or member.sparse is not None
                    or not set(member.pax_headers) <= {'path', 'linkpath', 'mtime', 'atime', 'ctime'}):
                raise ValueError('Arch archive has duplicate, special, unsafe or oversized member metadata')
            if not 0 <= member.size <= 1024**3:
                raise ValueError('Arch archive member exceeds its byte limit')
            total += member.size
            if total > 8 * 1024**3:
                raise ValueError('Arch archive exceeds its total byte limit')
            members[name] = member
            record = {'kind': 'dir' if member.isdir() else 'link' if member.issym() else 'file', 'mode': member.mode}
            if member.isdir():
                if (member.mode != 0o755 or member.size != 0
                        or name not in DIRECTORIES and not name.startswith('usr/lib/lurker/')):
                    raise ValueError('Arch archive directory is unrelated or has unsafe permissions')
            elif member.issym():
                if member.mode != 0o777 or member.size != 0 or name in CONTROLS:
                    raise ValueError('Arch archive link has unsafe permissions or control scope')
                files[name] = {'symlink': member.linkname}
                record['target'] = member.linkname
            else:
                executable = bool(member.mode & 0o111)
                if member.mode != (0o755 if executable else 0o644):
                    raise ValueError('Arch archive regular file has unsafe permissions')
                with source.extractfile(member) as stream:
                    if name in CONTROLS:
                        if executable or member.size > 1024**2:
                            raise ValueError('Arch package control is executable or oversized')
                        data = stream.read()
                        if len(data) != member.size:
                            raise ValueError('Arch package control bytes are truncated')
                        controls[name] = data
                        sha = hashlib.sha256(data).hexdigest()
                    else:
                        sha = hashlib.sha256()
                        for block in iter(lambda: stream.read(1024**2), b''):
                            sha.update(block)
                        sha = sha.hexdigest()
                        payload_bytes += member.size
                        files[name] = {'sha256': sha, 'executable': executable}
                record.update(bytes=member.size, sha256=sha)
            if name != '.MTREE':
                tree[name] = record
        if set(controls) != CONTROLS or files != expected_files:
            raise ValueError('Arch archive control set or payload differs from the verified stage and frozen integration assets')
        for name, member in members.items():
            if any(str(parent) in members and not members[str(parent)].isdir() for parent in PurePosixPath(name).parents):
                raise ValueError('Arch archive member has a nondirectory ancestor')
            if member.issym():
                target = resolve_link(name, members)
                if target in CONTROLS:
                    raise ValueError('Arch payload link points to package control metadata')
        mtree = inspect_mtree(controls['.MTREE'], tree)
    return {'files': files, 'controls': controls, 'control_sha256': {name: hashlib.sha256(data).hexdigest() for name, data in sorted(controls.items())},
            'payload_bytes': payload_bytes, 'directories': sorted(name for name, member in members.items() if member.isdir()), 'mtree': mtree}


def inspect_arch(package, expected_sha256, files, version, architecture, glibc_floor, journal):
    if platform.system() != 'Linux' or platform.machine() != architecture:
        raise ValueError('Arch package inspection requires its native Linux architecture')
    ids = [line[3:].strip().strip('"') for line in Path('/etc/os-release').read_text().splitlines() if line.startswith('ID=')]
    if ids != ['arch']:
        raise ValueError('Arch package inspection requires the native Arch profile')
    validate_files(files)
    package = Path(package)
    before = package.lstat()
    if (not package.is_absolute() or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 < before.st_size <= 8 * 1024**3 or sha256_file(package) != digest(expected_sha256)):
        raise ValueError('Arch package is not one bounded SHA-256-bound regular file')
    administrator_file(ZSTD)
    journal = Path(journal)
    journal.mkdir(mode=0o700)
    observed = native_query(journal, 'archive', [ZSTD, '--decompress', '--stdout', str(package)], timeout=600)
    if observed['exit'] != 0 or observed['stderr']['bytes']:
        raise ValueError('native Arch package decompression failed or produced a diagnostic')
    actual = archive_inventory(observed['stdout']['path'], files)
    metadata = inspect_metadata(actual['controls']['.PKGINFO'], actual['controls']['.BUILDINFO'], version, architecture, glibc_floor, actual['payload_bytes'])
    after = package.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or sha256_file(package) != expected_sha256:
        raise ValueError('Arch package changed during its independent inspection')
    return {'schema': 1, 'valid': True, 'sha256': expected_sha256, 'bytes': before.st_size, 'version': version,
            'architecture': architecture, 'files': files, 'directories': actual['directories'], 'metadata': metadata,
            'control_sha256': actual['control_sha256'], 'mtree': actual['mtree'], 'hooks_absent': True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error('inspection output must be a new file')
    try:
        if args.request.stat().st_size > 2 * 1024**2:
            raise ValueError('Arch package request exceeds its bounded protocol')
        request = load_json(args.request.read_bytes())
        fields(request, 'package sha256 files version architecture glibc_floor journal')
        result = inspect_arch(request['package'], request['sha256'], request['files'], request['version'], request['architecture'], request['glibc_floor'], request['journal'])
        code = 0
    except NativeProbeTimeout as error:
        result, code = {'schema': 1, 'valid': False, 'timed_out': True, 'retained': error.activity}, 124
    except (OSError, ValueError, TypeError, KeyError, EOFError, tarfile.TarError) as error:
        result, code = {'schema': 1, 'valid': False, 'error': str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
