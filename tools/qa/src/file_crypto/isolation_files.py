"""Copy only frozen ELF bytes into an owned E11 root without source mutations."""

import hashlib
import os
from pathlib import Path
import re
import stat

from lurker_lab.suites.packages.elf_runtime import MAX_FILE, elf_header, file_identity
from .file_discovery import absolute_path


def validate_runtime_file(record, login_uid):
    if type(login_uid) is not int or login_uid <= 0:
        raise ValueError('isolated runtime requires a non-root login owner')
    if not isinstance(record, dict) or set(record) != {'path', 'source', 'sha256', 'identity', 'elf'}:
        raise ValueError('isolated runtime record has unknown or missing fields')
    destination, source = absolute_path(record['path']), absolute_path(record['source'])
    allowed = ('/bin/', '/sbin/', '/lib/', '/lib64/', '/libexec/', '/usr/', '/opt/', '/home/', '/tmp/', '/var/tmp/', '/srv/')
    if not destination.startswith(allowed) or not source.startswith(allowed):
        raise ValueError('isolated runtime file is outside ordinary executable roots')
    if not isinstance(record['sha256'], str) or re.fullmatch('[a-f0-9]{64}', record['sha256']) is None:
        raise ValueError('isolated runtime file lacks a fixed byte digest')
    identity = record['identity']
    names = {'device', 'inode', 'bytes', 'mode', 'uid', 'gid', 'links', 'mtime_ns', 'ctime_ns'}
    if (not isinstance(identity, dict) or set(identity) != names or any(type(value) is not int for value in identity.values())
            or not stat.S_ISREG(identity['mode']) or identity['mode'] & 0o6022 or not identity['mode'] & 0o004
            or identity['uid'] not in {0, login_uid} or identity['gid'] < 0 or identity['links'] < 1
            or identity['device'] < 0 or identity['inode'] < 1 or not 64 <= identity['bytes'] <= MAX_FILE):
        raise ValueError('isolated runtime source identity or ordinary readable mode is invalid')
    header = record['elf']
    if (not isinstance(header, dict) or set(header) != {'class', 'byte_order', 'machine', 'type', 'interpreter'}
            or type(header['class']) is not int or header['class'] != 64 or header['byte_order'] not in {'little', 'big'}
            or type(header['machine']) is not int or not 1 <= header['machine'] <= 65535
            or type(header['type']) is not int or header['type'] not in {2, 3}):
        raise ValueError('isolated runtime ELF identity is invalid')
    if header['interpreter'] is not None:
        absolute_path(header['interpreter'])
    return destination, source


def owned_directory(descriptor):
    info = os.fstat(descriptor)
    # OpenBSD inherits the parent directory's group. Owner identity and the
    # absence of group/world writes define this boundary on every native OS.
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o6022:
        raise ValueError('isolated root directory owner, mode or type differs')
    return info


def copy_runtime_file(root_descriptor, record, login_uid):
    """Never execute a copied object, overwrite an entry, copy links or copy xattrs."""
    destination, source = validate_runtime_file(record, login_uid)
    owned_directory(root_descriptor)
    source_path = Path(source)
    if source_path.resolve(strict=True) != source_path:
        raise ValueError('isolated runtime source is no longer canonical')
    incoming = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    current, output = None, None
    try:
        current = os.dup(root_descriptor)
        if file_identity(os.fstat(incoming)) != record['identity'] or elf_header(incoming) != record['elf']:
            raise ValueError('isolated runtime source differs before copy')
        parts = destination[1:].split('/')
        for name in parts[:-1]:
            created = False
            try:
                os.mkdir(name, mode=0o700, dir_fd=current)
                created = True
            except FileExistsError:
                pass
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
            try:
                owned_directory(child)
                if created:
                    os.fchmod(child, 0o755)
                    os.fsync(child)
            except BaseException:
                os.close(child)
                raise
            os.close(current)
            current = child
        output = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=current)
        digest, offset = hashlib.sha256(), 0
        while offset < record['identity']['bytes']:
            data = os.pread(incoming, min(1024 * 1024, record['identity']['bytes'] - offset), offset)
            if not data:
                raise ValueError('isolated runtime source ended before its fixed byte count')
            digest.update(data)
            pending = memoryview(data)
            while pending:
                written = os.write(output, pending)
                if written <= 0:
                    raise ValueError('isolated runtime copy did not advance')
                pending = pending[written:]
            offset += len(data)
        if (digest.hexdigest() != record['sha256'] or file_identity(os.fstat(incoming)) != record['identity']
                or file_identity(source_path.lstat()) != record['identity']):
            raise ValueError('isolated runtime source bytes or identity changed during copy')
        os.fchmod(output, 0o755)
        os.fsync(output)
        copied = os.fstat(output)
        if (not stat.S_ISREG(copied.st_mode) or copied.st_nlink != 1 or copied.st_uid != os.geteuid()
                or stat.S_IMODE(copied.st_mode) != 0o755 or copied.st_size != offset):
            raise ValueError('isolated runtime copy has an unexpected identity')
        os.fsync(current)
        return {'path': destination, 'sha256': digest.hexdigest(), 'bytes': offset,
                'device': copied.st_dev, 'inode': copied.st_ino, 'uid': copied.st_uid, 'gid': copied.st_gid, 'mode': 0o755}
    finally:
        if output is not None:
            os.close(output)
        if current is not None:
            os.close(current)
        os.close(incoming)
