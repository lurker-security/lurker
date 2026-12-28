"""Inspect complete OpenBSD package bytes without extraction or native parsing."""

import argparse
import hashlib
from pathlib import Path
import platform
import re
import stat
import tarfile

from lurker_build.common.records import atomic_json, sha256_file
from .bsd_archive import complete_tar_stream, payload_links
from .bsd_payload import validate_bsd_files
from lurker_build.common.records import load_json
from .openbsd_metadata import PREFIX, inspect_plist, validate_dependencies, validate_wantlibs
from lurker_build.common.validation import digest, evidence_path, fields


CONTROLS = ('+CONTENTS', '+DESC')


def raw_headers(package):
    import gzip
    count, total, pending = 0, 0, False
    with gzip.open(package, 'rb') as source:
        while True:
            header = source.read(512)
            if len(header) != 512:
                raise ValueError('OpenBSD archive has a truncated raw header or missing tar end records')
            if not any(header):
                padding = 512
                for block in iter(lambda: source.read(1024**2), b''):
                    padding += len(block)
                    if any(block) or padding > 1024**2:
                        raise ValueError('OpenBSD archive has nonzero or excessive trailing data')
                if pending or padding < 1024:
                    raise ValueError('OpenBSD archive has an unfinished extension or incomplete end records')
                return
            member = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
            count += 1
            if (member.type not in {tarfile.REGTYPE, tarfile.SYMTYPE, tarfile.XHDTYPE}
                    or not 0 <= member.size <= (65536 if member.type == tarfile.XHDTYPE else 1024**3)
                    or count > 500004 or header[257:263] != b'ustar\0'):
                raise ValueError('OpenBSD archive has an unsupported, oversized or non-ustar raw header')
            evidence_path(member.name)
            total += member.size
            if total > 8*1024**3:
                raise ValueError('OpenBSD raw archive exceeds its expanded byte limit')
            extended = member.type == tarfile.XHDTYPE
            if extended and pending:
                raise ValueError('OpenBSD archive has consecutive extended headers')
            remaining, data = ((member.size+511)//512)*512, bytearray()
            while remaining:
                block = source.read(min(1024**2, remaining))
                if not block:
                    raise ValueError('OpenBSD archive has a truncated raw payload')
                if extended:
                    data.extend(block)
                remaining -= len(block)
            if extended:
                body, position, keys = bytes(data[:member.size]), 0, set()
                while position < len(body):
                    space = body.find(b' ', position, position+8)
                    if space == -1 or re.fullmatch(b'[1-9][0-9]{0,5}', body[position:space]) is None:
                        raise ValueError('OpenBSD extended record has an invalid length')
                    end = position+int(body[position:space])
                    record = body[space+1:end]
                    if end > len(body) or end <= space+1 or not record.endswith(b'\n') or b'=' not in record:
                        raise ValueError('OpenBSD extended record is truncated or malformed')
                    key, value = record[:-1].split(b'=', 1)
                    if key not in {b'path', b'linkpath'} or key in keys or not value or any(char < 32 for char in value):
                        raise ValueError('OpenBSD extended record repeats a key or has unsupported metadata')
                    keys.add(key)
                    position = end
                if not keys:
                    raise ValueError('OpenBSD extended header has no path or link record')
            pending = extended


def archive_inventory(package, expected_files):
    validate_bsd_files(expected_files, PREFIX)
    raw_headers(package)
    members, files, controls, sizes, total, ending, count = {}, {}, {}, {}, 0, 0, 0
    with tarfile.open(package, 'r:gz') as source:
        for member in source:
            name = evidence_path(member.name)
            count += 1
            if (name in controls or PREFIX+name in members or member.type not in {tarfile.REGTYPE, tarfile.SYMTYPE}
                    or member.uid != 0 or member.gid != 0 or member.uname != 'root' or member.gname != 'wheel'
                    or member.sparse is not None or not 0 <= member.size <= 1024**3 or not 0 <= member.mtime < 2**63
                    or set(member.pax_headers) - {'path', 'linkpath'}
                    or member.pax_headers.get('path', member.name) != member.name
                    or member.pax_headers.get('linkpath', member.linkname) != member.linkname):
                raise ValueError('OpenBSD archive has duplicate, special, unsafe or oversized member metadata')
            total += member.size
            ending = member.offset_data + ((member.size+511)//512)*512
            if total > 8*1024**3 or count > 250002:
                raise ValueError('OpenBSD expanded archive exceeds its inventory limit')
            if count <= len(CONTROLS):
                if (name != CONTROLS[count-1] or not member.isfile() or member.mode != 0o444
                        or member.size > (32*1024**2 if name == '+CONTENTS' else 1024**2)):
                    raise ValueError('OpenBSD archive lacks its ordered fixed package controls')
                with source.extractfile(member) as stream:
                    controls[name] = stream.read()
                if len(controls[name]) != member.size:
                    raise ValueError('OpenBSD package control is truncated')
                continue
            rooted = PREFIX+name
            if name.startswith('+') or rooted not in expected_files:
                raise ValueError('OpenBSD archive contains unplanned controls or payload paths')
            members[rooted] = member
            if member.issym():
                if member.mode != 0o555 or member.size != 0:
                    raise ValueError('OpenBSD payload link has unsafe permissions or content')
                files[rooted] = {'symlink': member.linkname}
            else:
                executable = bool(member.mode & 0o111)
                # OpenBSD includes regular-file type bits in some ustar modes
                # and strips write bits. The plist supplies original metadata.
                mode = 0o555 if executable else 0o444
                if member.mode not in {mode, stat.S_IFREG | mode} or member.mtime != 0:
                    raise ValueError('OpenBSD payload file has an unapproved native mode or nonzero archive timestamp')
                sha, length = hashlib.sha256(), 0
                with source.extractfile(member) as stream:
                    for block in iter(lambda: stream.read(1024**2), b''):
                        sha.update(block)
                        length += len(block)
                if length != member.size:
                    raise ValueError('OpenBSD payload file is truncated')
                files[rooted] = {'sha256': sha.hexdigest(), 'executable': executable}
                sizes[rooted] = length
        complete_tar_stream(source, ending)
    if set(controls) != set(CONTROLS) or files != expected_files:
        raise ValueError('OpenBSD archive controls or payload differ from the verified staging inputs')
    return {'files': files, 'sizes': sizes, 'controls': controls, 'directories': payload_links(members, PREFIX),
            'control_sha256': {name: hashlib.sha256(data).hexdigest() for name, data in sorted(controls.items())}}


def inspect_openbsd(package, expected_sha256, files, version, release, architecture, dependencies, wantlibs):
    if (platform.system() != 'OpenBSD' or platform.release() != release or platform.machine() != architecture
            or not isinstance(release, str) or re.fullmatch(r'[0-9]+\.[0-9]+', release) is None or architecture not in {'amd64', 'arm64'}):
        raise ValueError('OpenBSD package inspection requires its observed native release and architecture')
    validate_dependencies(dependencies)
    validate_wantlibs(wantlibs)
    package = Path(package)
    before = package.lstat()
    if (not package.is_absolute() or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 < before.st_size <= 8*1024**3 or sha256_file(package) != digest(expected_sha256)):
        raise ValueError('OpenBSD candidate is not one bounded SHA-256-bound regular package')
    actual = archive_inventory(package, files)
    plist = inspect_plist(actual['controls']['+CONTENTS'], files, version, architecture, dependencies, wantlibs, actual['sizes'], actual['controls']['+DESC'])
    after = package.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or sha256_file(package) != expected_sha256:
        raise ValueError('OpenBSD package changed during its independent inspection')
    return {'schema': 1, 'valid': True, 'sha256': expected_sha256, 'bytes': before.st_size, 'version': version,
            'release': release, 'architecture': architecture, 'dependencies': dependencies, 'wantlibs': wantlibs, 'files': files,
            'sizes': actual['sizes'], 'directories': actual['directories'], 'control_sha256': actual['control_sha256'],
            'plist': plist, 'scripts_absent': True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error('inspection output must be a new file')
    try:
        if args.request.stat().st_size > 16*1024**2:
            raise ValueError('OpenBSD package request exceeds its bounded protocol')
        request = load_json(args.request.read_bytes())
        fields(request, 'package sha256 files version release architecture dependencies wantlibs')
        result = inspect_openbsd(request['package'], request['sha256'], request['files'], request['version'], request['release'],
                                 request['architecture'], request['dependencies'], request['wantlibs'])
        code = 0
    except (OSError, ValueError, TypeError, KeyError, EOFError, tarfile.TarError) as error:
        result, code = {'schema': 1, 'valid': False, 'error': str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
