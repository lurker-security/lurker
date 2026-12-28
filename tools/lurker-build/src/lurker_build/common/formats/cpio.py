"""Inspect a bounded newc payload without extracting files or following links."""

import hashlib
from pathlib import PurePosixPath
import re
import stat
import tarfile

from lurker_build.common.validation import evidence_path
from lurker_build.common.formats.unix_stage import resolve_link


def inspect_newc(stream):
    members, files, directories, total = {}, {}, [], 0

    def exact(size):
        data = stream.read(size)
        if len(data) != size:
            raise ValueError('CPIO payload is truncated')
        return data

    def padding(size):
        if any(exact((-size) % 4)):
            raise ValueError('CPIO payload has nonzero alignment bytes')

    while True:
        header = exact(110)
        if header[:6] not in {b'070701', b'070702'} or re.fullmatch(rb'[a-fA-F0-9]{104}', header[6:]) is None:
            raise ValueError('CPIO payload lacks a complete newc header')
        ino, mode, uid, gid, links, mtime, size, dev_major, dev_minor, rdev_major, rdev_minor, name_size, checksum = (
            int(header[index:index + 8], 16) for index in range(6, 110, 8))
        if not 1 < name_size <= 4097 or size > 1024**3 or header[:6] == b'070701' and checksum != 0:
            raise ValueError('CPIO member exceeds its limits or has an invalid checksum field')
        name_data = exact(name_size)
        if name_data[-1:] != b'\0' or b'\0' in name_data[:-1]:
            raise ValueError('CPIO member name has an ambiguous terminator')
        padding(110 + name_size)
        name = name_data[:-1].decode('utf-8', errors='strict')
        if name == 'TRAILER!!!':
            if size != 0 or mode != 0 or uid != 0 or gid != 0 or rdev_major or rdev_minor or checksum:
                raise ValueError('CPIO trailer has a payload or unsafe metadata')
            tail = stream.read(1024**2 + 1)
            if len(tail) > 1024**2 or any(tail) or not members:
                raise ValueError('CPIO trailer is followed by data or has no payload')
            break
        name = evidence_path(name[2:] if name.startswith('./') else name)
        if name in members or len(members) >= 250000:
            raise ValueError('CPIO member is duplicated or exceeds the member limit')
        if uid != 0 or gid != 0 or mode & 0o7000 or rdev_major or rdev_minor:
            raise ValueError('CPIO member has unsafe ownership, permissions or device metadata')
        member = tarfile.TarInfo(name)
        if stat.S_ISDIR(mode):
            if size != 0 or stat.S_IMODE(mode) != 0o755 or links < 1:
                raise ValueError('CPIO directory has data or unsafe permissions')
            member.type = tarfile.DIRTYPE
            directories.append(name)
        elif stat.S_ISREG(mode):
            if links != 1 or stat.S_IMODE(mode) not in {0o644, 0o755}:
                raise ValueError('CPIO regular member has links or unsafe permissions')
            member.type = tarfile.REGTYPE
        elif stat.S_ISLNK(mode):
            if links != 1 or stat.S_IMODE(mode) != 0o777 or not 0 < size <= 16384:
                raise ValueError('CPIO symbolic link has unsafe metadata')
            member.type = tarfile.SYMTYPE
        else:
            raise ValueError('CPIO member is a special file')
        members[name] = member
        total += size
        if total > 8 * 1024**3:
            raise ValueError('CPIO payload exceeds its total byte limit')
        remaining, crc, digest, target = size, 0, hashlib.sha256(), bytearray()
        while remaining:
            data = exact(min(remaining, 1024**2))
            digest.update(data)
            if header[:6] == b'070702':
                crc = (crc + sum(data)) & 0xffffffff
            if member.issym():
                target.extend(data)
            remaining -= len(data)
        padding(size)
        if header[:6] == b'070702' and crc != checksum:
            raise ValueError('CPIO member checksum differs from its bytes')
        if member.issym():
            member.linkname = target.decode('utf-8', errors='strict')
            files[name] = {'symlink': member.linkname}
        elif member.isfile():
            files[name] = {'sha256': digest.hexdigest(), 'executable': bool(mode & 0o111)}
    for name, member in members.items():
        if any(str(parent) in members and not members[str(parent)].isdir() for parent in PurePosixPath(name).parents):
            raise ValueError('CPIO member has a nondirectory ancestor')
        if member.issym():
            target = resolve_link(name, members)
            if not (members[target].isfile() or members[target].isdir()):
                raise ValueError('CPIO symbolic link does not resolve to a payload file or directory')
    return {'files': files, 'directories': sorted(directories), 'bytes': total}
