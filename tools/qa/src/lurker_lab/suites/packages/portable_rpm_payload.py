"""Derive RPM installation expectations from the audited newc stream."""

import hashlib
from pathlib import PurePosixPath
import re
import stat

from lurker_lab.suites.bundles import load_json
from lurker_lab.common.formats.cpio import inspect_newc
from lurker_lab.common.formats.elf_libraries import elf_library_names
from lurker_lab.common.formats.linux_payload import validate_files
from lurker_lab.suites.schema import digest, evidence_path, fields, schema, sequence, text
from lurker_lab.common.formats.unix_stage import HOST_FUSE, MANIFEST, PRODUCTS, link_target


PREFIX = 'usr/lib/lurker/'
ENGINES = 'libexec/lurker/backends/'
JAVA = ENGINES + 'cryptomator/'
VERA = 'share/lurker/provenance/veracrypt-userspace/'
RUST_LICENSES = 'share/lurker/licenses/rust/'
BACKENDS = {'cryfs', 'cryptomator', 'gocryptfs', 'luks', 'luks1', 'veracrypt'}
EXECUTABLES = {'bin/' + name for name in PRODUCTS} | {
    ENGINES + name for name in ('gocryptfs', 'cryfs', 'lurker-veracrypt', 'lurker-veracrypt-create',
                                'cryptomator/runtime/bin/java', 'cryptomator/lurker-cryptomator')}
# These public integration files sit outside the private manifest.
ASSETS = {
    'usr/share/applications/io.lurker.desktop.desktop': '5bb1c0149fe51773061c5149b5a4a2aa37131cfcba728f77ffd05585ae317cbf',
    'usr/share/pixmaps/lurker.png': 'c1b8caa164354b5472359a30b73c4a05b12d247ebfb2d8d4d0d8d2952f167c64',
}


def _index(stream):
    """Locate data for selective reads. Leave mode, hash and CRC auditing to inspect_newc."""
    offsets, links = {}, {}
    for _ in range(250001):
        header = stream.read(110)
        if not re.fullmatch(rb'07070[12][0-9a-fA-F]{104}', header):
            raise ValueError('RPM payload has a malformed newc header')
        mode, size, length = (int(header[pos:pos + 8], 16) for pos in (14, 54, 94))
        if not 1 < length <= 4097 or size > 1024**3:
            raise ValueError('RPM payload member exceeds its size limit')
        name = stream.read(length)[:-1].decode()
        if name == 'TRAILER!!!':
            break
        name = evidence_path(name.removeprefix('./'))
        start = stream.tell() + (-stream.tell() % 4)
        offsets[name] = (start, size)
        if stat.S_ISLNK(mode):
            if size > 16384:
                raise ValueError('RPM link exceeds its size limit')
            stream.seek(start)
            links[name] = link_target(name, stream.read(size).decode())
        stream.seek(start + size + (-size % 4))
    else:
        raise ValueError('RPM payload exceeds its member limit')
    # Reject links through other links before resolving components in the shared auditor.
    for name, target in links.items():
        if target in links or any(str(parent) in links for parent in PurePosixPath(target).parents):
            raise ValueError('RPM link traverses another link')
        if name.startswith(PREFIX) and not target.startswith(PREFIX):
            raise ValueError('RPM private link leaves the application')
    stream.seek(0)
    return offsets


def _dependencies(rows, binaries, inventory):
    versions, seen = [], set()
    for row in rows:
        fields(row, 'file bundled dependencies')
        if type(row['bundled']) is not bool or not isinstance(row['dependencies'], list):
            raise ValueError('invalid RPM native dependency record')
        if not row['bundled']:
            continue
        name = link_target('root', row['file'])
        if name in seen or name not in binaries:
            raise ValueError('RPM native dependency inventory has an unknown or repeated binary')
        seen.add(name)
        names = set()
        for dep in row['dependencies']:
            names.add(text(dep['name']))
            expected = digest(dep['sha256'])
            if dep['bundled'] is True:
                target = link_target('root', dep['path'])
                if inventory.get(target, {}).get('sha256') != expected:
                    raise ValueError('RPM bundled library differs from its dependency digest')
            elif dep['bundled'] is not False or not re.fullmatch(r'/(?:usr/)?lib(?:64)?/[A-Za-z0-9_+.-]+[.]so(?:[.][0-9]+)*', dep['path']):
                raise ValueError('RPM external library has an unsafe path')
            for value in sequence(dep['required_versions'], text):
                if re.fullmatch(r'GLIBC_[0-9]+(?:\.[0-9]+)+', value):
                    versions.append(tuple(map(int, value[6:].split('.'))))
        if not set(binaries[name]['needed']) <= names:
            raise ValueError('RPM native inventory omits a required ELF library for ' + name)
    if not versions or seen != binaries.keys():
        raise ValueError('RPM omits a native binary dependency record or glibc requirement')
    return '.'.join(map(str, max(versions)))


def inspect_payload(stream, product_commit=None):
    offsets = _index(stream)
    payload = inspect_newc(stream)
    files = validate_files(payload['files'])
    for name, expected in ASSETS.items():
        if files[name] != {'sha256': expected, 'executable': False}:
            raise ValueError('RPM integration asset differs from the fixed package profile: ' + name)
    private = {name[len(PREFIX):]: value for name, value in files.items() if name.startswith(PREFIX)}

    def read(name, limit):
        start, size = offsets[PREFIX + name]
        if size > limit:
            raise ValueError('RPM metadata or executable exceeds its size limit: ' + name)
        stream.seek(start)
        data = stream.read(size)
        if hashlib.sha256(data).hexdigest() != private[name].get('sha256'):
            raise ValueError('RPM member is not the audited regular file: ' + name)
        return data

    def metadata(name):
        if private.get(name, {}).get('executable') is not False:
            raise ValueError('RPM missing required regular metadata: ' + name)
        return load_json(read(name, 16 * 1024**2))

    manifest = metadata(MANIFEST)
    schema(manifest['schema'])
    commit = manifest.get('source_commit')
    if commit is not None:
        digest(commit, git=True)
        if product_commit is not None and commit != product_commit:
            raise ValueError('RPM embedded revision differs from the assigned product commit')
    if (manifest['os'] != 'Linux' or manifest['architecture'] != 'x86_64' or not manifest['desktop_runtime']
            or set(sequence(manifest['selected_backends'], text, unique=True)) != BACKENDS):
        raise ValueError('RPM manifest differs from its Linux platform or full backend profile')
    inventory = manifest['files']
    if inventory != {name: value for name, value in private.items() if name != MANIFEST}:
        raise ValueError('RPM private manifest differs from the complete payload')
    for name in sorted(EXECUTABLES):
        if inventory.get(name, {}).get('executable') is not True:
            raise ValueError('RPM omits a required executable: ' + name)
    binaries = {}
    for name, value in inventory.items():
        base = PurePosixPath(name).name
        if (HOST_FUSE.fullmatch(base) or base in {'lurker-fs', 'lklfuse'}
                or name not in EXECUTABLES and not name.startswith((
                    JAVA, ENGINES + 'lib/', 'share/lurker/licenses/', 'share/lurker/provenance/'))
                and name != ENGINES + 'private-libraries.json'):
            raise ValueError('unexpected private RPM member: ' + name)
        if 'symlink' in value:
            if not name.startswith(JAVA + 'runtime/'):
                raise ValueError('unexpected private RPM link: ' + name)
            continue
        if value['executable'] and name.startswith('share/'):
            raise ValueError('RPM metadata cannot be executable')
        if type(value['executable']) is not bool:
            raise ValueError('RPM manifest executable flag must be boolean')
        if name == JAVA + 'lurker-cryptomator':
            if not read(name, 1024**2).startswith(b'#!/bin/sh\n'):
                raise ValueError('RPM Cryptomator launcher has an unexpected interpreter')
        elif value['executable'] or base.endswith('.so') or '.so.' in base:
            data = read(name, 512 * 1024**2)
            info = elf_library_names(data)
            if info is None or data[16:18] not in (b'\x02\x00', b'\x03\x00'):
                raise ValueError('RPM expects a native x86_64 executable or library: ' + name)
            binaries[name] = info
    floor = _dependencies(manifest['native_dependencies'], binaries, inventory)
    rust = metadata('share/lurker/provenance/rust-binaries.json')
    notices = metadata(RUST_LICENSES + 'packages.json')
    if (rust.get('source_commit') != commit or notices.get('source_commit') != commit
            or rust['backend'] != 'binaries' or sorted(notices['products']) != sorted(PRODUCTS)
            or not notices['packages'] or rust['rust_notices']['files'] != {
                k[len(RUST_LICENSES):]: v for k, v in inventory.items() if k.startswith(RUST_LICENSES)}
            or any(rust['files'][p]['sha256'] != inventory['bin/' + p]['sha256'] for p in PRODUCTS)):
        raise ValueError('RPM Rust provenance or license inventory differs from shipped products')
    for backend in ('cryfs', 'gocryptfs'):
        record = metadata('share/lurker/provenance/' + backend + '.json')
        if record['backend'] != backend or record['sha256'] != inventory[ENGINES + backend]['sha256']:
            raise ValueError('RPM backend provenance differs from ' + backend)
    vera = metadata(VERA + 'artifact-manifest.json')
    if (vera['backend'] != 'veracrypt-userspace' or vera.get('source_commit') != commit
            or vera['os'] != 'Linux' or vera['architecture'] != 'x86_64'):
        raise ValueError('RPM VeraCrypt provenance differs from the native product')
    for name in ('lurker-veracrypt', 'lurker-veracrypt-create', 'private-libraries.json'):
        if vera['files'][name] != inventory[ENGINES + name]:
            raise ValueError('RPM VeraCrypt provenance differs from ' + name)
    libraries = metadata(ENGINES + 'private-libraries.json')
    for name, record in inventory.items():
        if name.startswith(ENGINES + 'lib/') and libraries['files'][name[len(ENGINES):]]['sha256'] != record['sha256']:
            raise ValueError('RPM private library differs from its declared digest')
    java = metadata(JAVA + 'manifest.json')
    java_files = {}
    for name, record in inventory.items():
        if not name.startswith(JAVA) or name == JAVA + 'manifest.json':
            continue
        if 'symlink' in record:
            target = link_target(name, record['symlink'])
            if not target.startswith(JAVA):
                raise ValueError('RPM Cryptomator link leaves its private runtime')
            record = inventory[target]
        java_files[name[len(JAVA):]] = record['sha256']
    if (java['backend'] != 'cryptomator' or java['architecture'] != 'x86_64' or java['os'] != 'Linux'
            or java['files'] != java_files):
        raise ValueError('RPM private Cryptomator inventory differs from its manifest')
    return payload, floor, commit
