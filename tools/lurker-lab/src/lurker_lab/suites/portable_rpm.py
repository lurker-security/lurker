"""Read a supplied Fedora or Leap RPM without installing or running its contents."""

import hashlib
from pathlib import Path
import platform
import re
import stat
import struct

from lurker_lab.common.records import sha256_file
from lurker_lab.common.transport.ssh import NATIVE_IDENTITIES
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from .portable_rpm_payload import inspect_payload
from lurker_lab.common.formats.rpm_headers import (DEPENDENCIES, HEADER_QUERY, IDENTITY, REQUIRES_QUERY,
                          dependency_inventory, header_inventory, scalar)
from lurker_lab.common.formats.rpm_package import RPM, RPM2CPIO, RPM_MACROS, RPM_RC


# RPM wire-format tag IDs and their required storage types.
HEADER_SHA256, PAYLOAD_DIGEST, PAYLOAD_DIGEST_ALGO = 273, 5092, 5093
INT32, STRING, STRING_ARRAY = 4, 6, 8

POLICY_TAGS = ('CONFLICTNAME', 'OBSOLETENAME', 'RECOMMENDNAME', 'SUGGESTNAME', 'SUPPLEMENTNAME',
               'ENHANCENAME', 'PREFIXES', 'TRIGGERNAME', 'FILETRIGGERNAME', 'TRANSFILETRIGGERNAME')
POLICY_QUERY = ''.join('%|' + tag + '?{true}:{false}|\\n' for tag in POLICY_TAGS)
POLICY_QUERY += '[%{PROVIDENAME:json}\\t%{PROVIDEVERSION:json}\\t%{PROVIDEFLAGS:json}\\n]'


def _header(stream):
    """Read only the RPM index and store needed for the two SHA-256 checks."""
    lead = stream.read(16)
    if len(lead) != 16 or lead[:8] != b'\x8e\xad\xe8\x01\0\0\0\0':
        raise ValueError('invalid RPM header magic or reserved bytes')
    count, size = struct.unpack('>II', lead[8:])
    if not 0 < count <= 65536 or not 0 < size <= 64 * 1024**2:
        raise ValueError('RPM header exceeds its inspection bounds')
    index = stream.read(count * 16)
    store = stream.read(size)
    if len(index) != count * 16 or len(store) != size:
        raise ValueError('truncated RPM header or index')
    tags = {}
    for tag, kind, offset, entries in struct.iter_unpack('>IIII', index):
        if offset >= size or tag in tags:
            raise ValueError('RPM index has an invalid offset or duplicate tag')
        tags[tag] = (kind, entries, store[offset:offset + 65])
    return tags, hashlib.sha256(lead + index + store).hexdigest()


def _verify_digests(path):
    # Native queries inspect the header. Bind it to the full compressed stream,
    # including bytes after the last CPIO member, before calling the native tools.
    with path.open('rb') as stream:
        lead = stream.read(96)
        if len(lead) != 96 or lead[:4] != b'\xed\xab\xee\xdb' or lead[6:8] != b'\0\0':
            raise ValueError('file lacks a binary RPM lead')
        signatures, _ = _header(stream)
        if any(stream.read(-stream.tell() % 8)):
            raise ValueError('nonzero RPM signature padding')
        header, actual = _header(stream)
        if signatures.get(HEADER_SHA256) != (STRING, 1, actual.encode() + b'\0'):
            raise ValueError('RPM header SHA-256 is missing or incorrect')
        if header.get(PAYLOAD_DIGEST_ALGO, ())[:2] != (INT32, 1) or header[PAYLOAD_DIGEST_ALGO][2][:4] != struct.pack('>I', 8):
            raise ValueError('RPM requires SHA-256 for its compressed payload')
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
        if header.get(PAYLOAD_DIGEST) != (STRING_ARRAY, 1, actual.encode() + b'\0'):
            raise ValueError('RPM payload SHA-256 is missing or incorrect')


def _check_policy(content, version):
    lines = content.splitlines()
    if lines[:len(POLICY_TAGS)] != ['false'] * len(POLICY_TAGS):
        raise ValueError('RPM has unexpected dependency, relocation or trigger metadata')
    provides = [tuple(map(scalar, line.split('\t'))) for line in lines[len(POLICY_TAGS):]]
    if sorted(provides) != [('lurker', version + '-1', 8), ('lurker(x86-64)', version + '-1', 8)]:
        raise ValueError('RPM advertises unexpected native providers')


def _check_glibc(providers, architecture, floor):
    # --whatprovides looks up capability names literally. Compare the installed
    # native version separately so an i686 registration cannot satisfy the floor.
    versions = []
    for line in providers.splitlines():
        name, arch, version = line.split('\t')
        if name == 'glibc' and arch == architecture:
            versions.append(version)
    if (len(versions) != 1 or not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', versions[0])
            or tuple(map(int, versions[0].split('.'))) < tuple(map(int, floor.split('.')))):
        raise ValueError(f'missing RPM runtime dependencies: require {architecture} glibc >= {floor}')


def _check_host(identity):
    native = identity.system, identity.arch, identity.distribution
    if (identity.host_id not in {'fedora', 'opensuse'} or NATIVE_IDENTITIES[identity.host_id] != native
            or platform.system() != identity.system or platform.machine() != identity.arch
            or platform.freedesktop_os_release()['ID'] != identity.distribution):
        raise ValueError('RPM requires the assigned native Fedora or Leap x86_64 worker')
    for tool in (RPM, RPM2CPIO, RPM_MACROS, RPM_RC):
        administrator_file(tool)


def inspect_package(path, identity, scratch, *, product_commit=None):
    """Return the file-derived inputs required by the protected RPM installer."""
    try:
        info = path.lstat()
        if (not path.is_absolute() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 0 < info.st_size <= 8 * 1024**3):
            raise ValueError('RPM must be a single bounded regular file')
        _verify_digests(path)
        _check_host(identity)
        before = sha256_file(path)
        base = [RPM, '--rcfile', RPM_RC, '--macros', RPM_MACROS, '--dbpath', '/usr/lib/sysimage/rpm']

        def query(label, argv, limit=1024**2):
            result = native_query(scratch, label, argv, timeout=600, limit=limit)
            if result['exit'] != 0 or result['stderr']['bytes']:
                if label == 'installed-runtime' and result['exit'] != 0:
                    lines = Path(result['stdout']['path']).read_text().splitlines()
                    missing = [line for line in lines if line.startswith('no package provides ')]
                    if missing:
                        raise ValueError('missing RPM runtime dependencies: ' + ', '.join(missing))
                raise ValueError('native RPM ' + label + ' check failed or produced a diagnostic')
            return Path(result['stdout']['path'])

        def metadata(label, spec, limit=1024**2):
            return query(label, [*base, '-qp', '--qf', spec, str(path)], limit).read_text()

        headers = metadata('headers', HEADER_QUERY, 64 * 1024**2)
        version = scalar(headers.splitlines()[IDENTITY.index('VERSION')])
        if not isinstance(version, str) or not re.fullmatch(r'[0-9][0-9A-Za-z.+~^]*', version):
            raise ValueError('invalid RPM product version')
        _check_policy(metadata('policy', POLICY_QUERY), version)
        dependencies = metadata('dependencies', REQUIRES_QUERY)
        with query('payload', [RPM2CPIO, str(path)], 8 * 1024**3).open('rb') as stream:
            payload, floor, revision = inspect_payload(stream, product_commit)
        files = payload['files']
        observed = header_inventory(headers, files, version, identity.arch)
        if observed['directories'] != payload['directories']:
            raise ValueError('RPM directory list differs between header and CPIO')
        dependency_inventory(dependencies, identity.distribution, floor)
        requirements = sorted(DEPENDENCIES[identity.distribution]) + ['glibc']
        providers = query('installed-runtime', [*base, '-q', '--whatprovides', '--qf',
                            '%{NAME}\\t%{ARCH}\\t%{VERSION}\\n', *requirements])
        _check_glibc(providers.read_text(), identity.arch, floor)
        after = path.lstat()
        if (info.st_ino != after.st_ino or info.st_dev != after.st_dev
                or info.st_ctime_ns != after.st_ctime_ns or sha256_file(path) != before):
            raise ValueError('RPM changed during native inspection')
        native = {'architecture': identity.arch, 'distribution': identity.distribution, 'glibc_floor': floor}
        return {'version': version, 'files': files, 'native': native, 'product_commit': revision}
    except (OSError, KeyError, IndexError, TypeError, AttributeError, RecursionError) as error:
        raise ValueError(f'cannot inspect RPM input or native metadata: {error}') from error
