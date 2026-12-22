"""Bounded native ELF interpreter and loader-closure inputs for E11 roots."""

import hashlib
import os
from pathlib import Path
import re
import stat
import struct

from lurker_lab.suites.file_crypto.file_discovery import absolute_path


SYSTEMS = {'Linux', 'FreeBSD', 'DragonFly', 'NetBSD', 'OpenBSD'}
MAX_FILE = 128 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024


def file_identity(info):
    return {'device': info.st_dev, 'inode': info.st_ino, 'bytes': info.st_size, 'mode': info.st_mode,
            'uid': info.st_uid, 'gid': info.st_gid, 'links': info.st_nlink,
            'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns}


def elf_header(descriptor):
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o6000 or not 64 <= info.st_size <= MAX_FILE:
        raise ValueError('ELF runtime source must be a bounded ordinary regular file')
    header = os.pread(descriptor, 64, 0)
    if len(header) != 64 or header[:7] not in (b'\x7fELF\x02\x01\x01', b'\x7fELF\x02\x02\x01'):
        raise ValueError('runtime source is not a supported version-one 64-bit ELF object')
    order = '<' if header[5] == 1 else '>'
    fields = struct.unpack(order + '16sHHIQQQIHHHHHH', header)
    kind, machine, version, offset, size, count = fields[1], fields[2], fields[3], fields[5], fields[9], fields[10]
    if (kind not in {2, 3} or version != 1 or fields[8] != 64 or size != 56 or not 1 <= count <= 128
            or offset < 64 or offset + size * count > min(info.st_size, 1024 * 1024)):
        raise ValueError('ELF program header table is outside the supported bound')
    table = os.pread(descriptor, size * count, offset)
    if len(table) != size * count:
        raise ValueError('ELF program header table is truncated')
    interpreters = []
    for index in range(count):
        program = struct.unpack_from(order + 'IIQQQQQQ', table, index * size)
        if program[0] != 3:
            continue
        start, length = program[2], program[5]
        if not 2 <= length <= 4096 or start < 64 or start + length > info.st_size:
            raise ValueError('ELF interpreter field is outside its file bound')
        value = os.pread(descriptor, length, start)
        if len(value) != length or not value.endswith(b'\x00') or b'\x00' in value[:-1]:
            raise ValueError('ELF interpreter field is not one terminated path')
        try:
            interpreters.append(absolute_path(value[:-1].decode('ascii')))
        except UnicodeError:
            raise ValueError('ELF interpreter path is not ASCII') from None
    if len(interpreters) > 1:
        raise ValueError('ELF object declares more than one interpreter')
    return {'class': 64, 'byte_order': 'little' if order == '<' else 'big', 'machine': machine,
            'type': kind, 'interpreter': interpreters[0] if interpreters else None}


def observe_elf(value):
    """Follow the caller-selected source once, then bind its opened inode and bytes."""
    destination = absolute_path(str(value))
    source = Path(destination).resolve(strict=True)
    absolute_path(str(source))
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = file_identity(os.fstat(descriptor))
        header = elf_header(descriptor)
        digest, offset = hashlib.sha256(), 0
        while offset < before['bytes']:
            data = os.pread(descriptor, min(1024 * 1024, before['bytes'] - offset), offset)
            if not data:
                raise ValueError('ELF runtime source changed while reading')
            digest.update(data)
            offset += len(data)
        if file_identity(os.fstat(descriptor)) != before or file_identity(source.lstat()) != before:
            raise ValueError('ELF runtime source changed during observation')
        return {'path': destination, 'source': str(source), 'sha256': digest.hexdigest(), 'identity': before, 'elf': header}
    finally:
        os.close(descriptor)


def parse_ldd(system, executable, output):
    """Map each required path in the isolated root to the file that the loader selected."""
    if system not in SYSTEMS or not isinstance(output, str) or len(output.encode('utf-8')) > 1024 * 1024:
        raise ValueError('unsupported native loader system or output bound')
    executable = absolute_path(str(executable))
    result, lines, heading = {}, output.splitlines(), False
    if len(lines) > 512:
        raise ValueError('native loader output exceeds its line bound')
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if system != 'Linux' and line == executable + ':' and not heading:
            heading = True
            continue
        if system == 'OpenBSD':
            if line.split() == ['Start', 'End', 'Type', 'Open', 'Ref', 'GrpRef', 'Name']:
                continue
            values = line.split()
            if (not heading or len(values) != 7 or any(re.fullmatch('[a-fA-F0-9]+', value) is None for value in values[:2])
                    or values[2] not in {'exe', 'rlib', 'dlib', 'ld.so'} or any(not value.isdecimal() for value in values[3:6])):
                raise ValueError('native OpenBSD loader line is not a complete object record')
            path = absolute_path(values[6])
            if path != executable:
                result[path] = path
            continue
        synthetic = 'linux-vdso.so.1' if system == 'Linux' else '[vdso]' if system == 'FreeBSD' else None
        if synthetic and re.fullmatch(re.escape(synthetic) + r' \(0x[a-fA-F0-9]+\)', line):
            continue
        dependency = re.fullmatch(r'([^\s]+) => (/[^\s]+)(?: \(0x[a-fA-F0-9]+\))?', line)
        loader = re.fullmatch(r'(/[^\s]+) \(0x[a-fA-F0-9]+\)', line) if system == 'Linux' else None
        if dependency:
            name = dependency[1]
            source = target = absolute_path(dependency[2])
            # glibc can select a fully versioned file through the host cache.
            # The isolated root has no cache. Keep the requested library name.
            if system == 'Linux' and '/glibc-hwcaps/' in source and name != Path(source).name:
                soname = re.fullmatch(r'(lib[A-Za-z0-9_.+-]+\.so)(?:\.[0-9]+)*', name)
                if not soname or not Path(source).name.startswith(soname[1] + '.'):
                    raise ValueError('The loader name differs from the selected library')
                target = str(Path(source).with_name(name))
        elif loader:
            source = target = absolute_path(loader[1])
        else:
            raise ValueError('native loader output contains an unresolved or unknown line')
        if result.setdefault(target, source) != source:
            raise ValueError('The loader reported conflicting files for the same library')
    if system != 'Linux' and not heading:
        raise ValueError('native loader output lacks its executable heading')
    if not result:
        raise ValueError('dynamic native loader output has no resolved objects')
    return result


def runtime_manifest(executable, system, query):
    """Run the native loader only as the login user through the caller's guardian."""
    if os.geteuid() == 0 or system not in SYSTEMS:
        raise ValueError('native loader observation requires a supported login-user host')
    entry = observe_elf(executable)
    if not entry['identity']['mode'] & 0o111:
        raise ValueError('ELF runtime entry has no executable permission')
    interpreter = entry['elf']['interpreter']
    paths, loader_output_sha256 = {}, None
    if interpreter is not None:
        observed = query(['/usr/bin/ldd', entry['source']])
        if (not isinstance(observed, dict) or set(observed) != {'exit', 'stdout', 'stderr'}
                or type(observed['exit']) is not int or observed['exit'] != 0 or observed['stderr'] != ''):
            raise ValueError('native loader did not complete with an unambiguous output')
        paths = parse_ldd(system, entry['source'], observed['stdout'])
        loader_output_sha256 = hashlib.sha256(observed['stdout'].encode('utf-8')).hexdigest()
        if paths.setdefault(interpreter, interpreter) != interpreter:
            raise ValueError('A library conflicts with the ELF interpreter')
    records = {entry['path']: entry}
    pending = sorted(paths)
    while pending:
        path = pending.pop(0)
        if path not in records:
            records[path] = observe_elf(paths.get(path, path))
            # A shared object can also declare an interpreter. Preserve its
            # exact path even when the loader trace reports only another alias.
            additional = records[path]['elf']['interpreter']
            if additional is not None and additional not in records and additional not in pending:
                pending.append(additional)
        if len(records) > 256 or sum(item['identity']['bytes'] for item in records.values()) > MAX_TOTAL:
            raise ValueError('ELF runtime closure exceeds its file or total byte bound')
    for record in records.values():
        if any(record['elf'][name] != entry['elf'][name] for name in ('class', 'byte_order', 'machine')):
            raise ValueError('ELF runtime closure contains a different machine ABI')
        if observe_elf(record['path']) != record:
            raise ValueError('ELF runtime source changed during native loader observation')
    return {'schema': 1, 'system': system, 'entry': entry['path'],
            'files': [records[name] | {'path': name} for name in sorted(records)],
            'loader_output_sha256': loader_output_sha256}
