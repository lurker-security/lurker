"""Inspect a Gentoo bundle and its compressed payload without executing code."""

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import platform
import stat
import tarfile

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.records import load_json
from .gentoo_metadata import inspect_metadata, repository_files
from .linux_payload import validate_files
from lurker_lab.common.validation import digest, evidence_path, fields
from lurker_lab.common.formats.unix_stage import resolve_link


DIRECTORIES = {'usr', 'usr/bin', 'usr/lib', 'usr/lib/lurker', 'usr/share', 'usr/share/applications', 'usr/share/pixmaps'}
REPOSITORY_DIRECTORIES = {'repository', 'repository/profiles', 'repository/metadata', 'repository/app-crypt',
                          'repository/app-crypt/lurker', 'distfiles'}


class DistfileReader:
    def __init__(self, stream):
        self.stream, self.bytes = stream, 0
        self.hashes = {name: hashlib.new(name) for name in ('sha256', 'blake2b', 'sha512')}

    def read(self, size):
        if not 0 < size <= 1024**2:
            raise ValueError('Gentoo distfile reads must have a bounded block size')
        block = self.stream.read(size)
        self.bytes += len(block)
        if self.bytes > 8 * 1024**3:
            raise ValueError('Gentoo distfile exceeds its byte limit')
        for value in self.hashes.values():
            value.update(block)
        return block


def member_identity(member, members, owner):
    name = evidence_path(member.name)
    if (name in members or len(members) >= 250000 or not (member.isdir() or member.isfile() or member.issym())
            or type(member.uid) is not int or not 0 < member.uid < 2**32 or type(member.gid) is not int or not 0 <= member.gid < 2**32
            or (member.uid, member.gid) != owner or member.mode & 0o7000 or member.sparse is not None
            or not set(member.pax_headers) <= {'path', 'linkpath', 'mtime', 'atime', 'ctime'}
            or not 0 <= member.size <= 8 * 1024**3):
        raise ValueError('Gentoo archive has duplicate, special, unsafe or oversized member metadata')
    if member.isdir() and (member.mode != 0o755 or member.size != 0):
        raise ValueError('Gentoo archive directory has unsafe permissions or content')
    if member.issym() and (member.mode != 0o777 or member.size != 0):
        raise ValueError('Gentoo archive link has unsafe permissions or content')
    if member.isfile() and member.mode not in {0o644, 0o755}:
        raise ValueError('Gentoo archive regular file has unsafe permissions')
    members[name] = member
    return name


def payload_inventory(stream, expected_files, owner):
    members, files, directories, total = {}, {}, [], 0
    with tarfile.open(fileobj=stream, mode='r|gz') as source:
        for member in source:
            name = member_identity(member, members, owner)
            if name == 'lurker-install' and member.isdir():
                continue
            if not name.startswith('lurker-install/'):
                raise ValueError('Gentoo distfile lacks its sole installation payload root')
            relative = name.removeprefix('lurker-install/')
            if member.isdir():
                if relative not in DIRECTORIES and not relative.startswith('usr/lib/lurker/'):
                    raise ValueError('Gentoo payload contains an unrelated directory')
                directories.append(relative)
            elif member.issym():
                files[relative] = {'symlink': member.linkname}
            else:
                if member.size > 1024**3:
                    raise ValueError('Gentoo payload file exceeds its byte limit')
                total += member.size
                if total > 8 * 1024**3:
                    raise ValueError('Gentoo expanded payload exceeds its byte limit')
                with source.extractfile(member) as content:
                    sha, count = hashlib.sha256(), 0
                    for block in iter(lambda: content.read(1024**2), b''):
                        sha.update(block)
                        count += len(block)
                if count != member.size:
                    raise ValueError('Gentoo payload has truncated file content')
                files[relative] = {'sha256': sha.hexdigest(), 'executable': member.mode == 0o755}
    if files != expected_files or 'lurker-install' not in members:
        raise ValueError('Gentoo payload differs from the verified stage and frozen integration assets')
    for name, member in members.items():
        if any(str(parent) != '.' and (str(parent) not in members or not members[str(parent)].isdir()) for parent in PurePosixPath(name).parents):
            raise ValueError('Gentoo payload member has a missing or nondirectory ancestor')
        if member.issym():
            resolve_link(name, members)
    return {'files': files, 'directories': sorted(directories), 'payload_bytes': total}


def archive_inventory(package, expected_files, version, commit, architecture, glibc_floor):
    validate_files(expected_files)
    expected_controls, payload = repository_files(version, commit, architecture, glibc_floor)
    control_names = set(expected_controls) | {'repository/app-crypt/lurker/Manifest'}
    members, controls, owner, actual, distfile = {}, {}, None, None, None
    with tarfile.open(package, 'r|gz') as source:
        for member in source:
            if owner is None:
                owner = (member.uid, member.gid)
            name = member_identity(member, members, owner)
            if member.isdir():
                if name not in REPOSITORY_DIRECTORIES:
                    raise ValueError('Gentoo bundle contains an unrelated directory')
            elif member.isfile() and name in control_names:
                if member.mode != 0o644 or member.size > 1024**2:
                    raise ValueError('Gentoo repository control is executable or oversized')
                with source.extractfile(member) as content:
                    controls[name] = content.read()
                if len(controls[name]) != member.size:
                    raise ValueError('Gentoo repository has truncated control bytes')
            elif member.isfile() and name == 'distfiles/' + payload and actual is None:
                if member.mode != 0o644 or not 0 < member.size <= 8 * 1024**3:
                    raise ValueError('Gentoo distfile has unsafe permissions or size')
                with source.extractfile(member) as content:
                    reader = DistfileReader(content)
                    actual = payload_inventory(reader, expected_files, owner)
                    while reader.read(1024**2):
                        pass
                if reader.bytes != member.size:
                    raise ValueError('Gentoo distfile is truncated')
                distfile = {'bytes': reader.bytes, **{name: value.hexdigest() for name, value in reader.hashes.items()}}
            else:
                raise ValueError('Gentoo bundle contains an unplanned file, link or executable control')
    if actual is None or set(members) != REPOSITORY_DIRECTORIES | control_names | {'distfiles/' + payload}:
        raise ValueError('Gentoo bundle lacks its exact repository and distfile layout')
    metadata = inspect_metadata(controls, version, commit, architecture, glibc_floor, distfile['bytes'],
                                {name: distfile[name] for name in ('blake2b', 'sha512')})
    return {**actual, 'metadata': metadata, 'distfile': distfile, 'archive_owner': {'uid': owner[0], 'gid': owner[1]}}


def inspect_gentoo(package, expected_sha256, files, version, commit, architecture, glibc_floor):
    if platform.system() != 'Linux' or platform.machine() != architecture:
        raise ValueError('Gentoo bundle inspection requires its native Linux architecture')
    ids = [line[3:].strip().strip('\'"') for line in Path('/etc/os-release').read_text().splitlines() if line.startswith('ID=')]
    if ids != ['gentoo']:
        raise ValueError('Gentoo bundle inspection requires the native Gentoo profile')
    package = Path(package)
    before = package.lstat()
    if (not package.is_absolute() or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 < before.st_size <= 8 * 1024**3 or sha256_file(package) != digest(expected_sha256)):
        raise ValueError('Gentoo bundle is not one bounded SHA-256-bound regular file')
    actual = archive_inventory(package, files, version, commit, architecture, glibc_floor)
    after = package.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or sha256_file(package) != expected_sha256:
        raise ValueError('Gentoo bundle changed during its independent inspection')
    return {'schema': 1, 'valid': True, 'sha256': expected_sha256, 'bytes': before.st_size, 'version': version,
            'source_commit': commit, 'architecture': architecture, **actual, 'recipe_exact': True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error('inspection output must be a new file')
    try:
        if args.request.stat().st_size > 2 * 1024**2:
            raise ValueError('Gentoo package request exceeds its bounded protocol')
        request = load_json(args.request.read_bytes())
        fields(request, 'package sha256 files version commit architecture glibc_floor')
        result = inspect_gentoo(request['package'], request['sha256'], request['files'], request['version'],
                                request['commit'], request['architecture'], request['glibc_floor'])
        code = 0
    except (OSError, ValueError, TypeError, KeyError, EOFError, tarfile.TarError) as error:
        result, code = {'schema': 1, 'valid': False, 'error': str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
