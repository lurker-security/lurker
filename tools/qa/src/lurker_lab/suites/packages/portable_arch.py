"""Admit a standalone Arch release without extracting or running its payload."""

import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile
import zlib

from lurker_lab.common.formats.arch_metadata import PKG_FIELDS, inspect_metadata, parse_metadata
from lurker_lab.common.formats.arch_package import ZSTD, archive_inventory
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.formats.linux_payload import validate_files
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from .portable_arch_runtime import BACKENDS, CRYPTO, inspect_runtime
from lurker_lab.suites.schema import digest, evidence_path, sequence, text
from lurker_lab.common.formats.unix_stage import HOST_FUSE, MANIFEST, PRODUCTS, resolve_bundled_dependency


ROOT = 'usr/lib/lurker/'
LICENSES = 'share/lurker/licenses/'
PROVENANCE = 'share/lurker/provenance/'
BACKEND_NAMES = ['cryfs', 'cryptomator', 'gocryptfs', 'luks', 'luks1', 'veracrypt']
# Frozen Linux integration assets are outside the package's private manifest.
ASSETS = {
    'usr/share/applications/io.lurker.desktop.desktop': '5bb1c0149fe51773061c5149b5a4a2aa37131cfcba728f77ffd05585ae317cbf',
    'usr/share/pixmaps/lurker.png': 'c1b8caa164354b5472359a30b73c4a05b12d247ebfb2d8d4d0d8d2952f167c64',
}


def _metadata(source, members, name):
    member = members.get(name)
    if member is None or not member.isfile() or not 0 < member.size <= 16 * 1024**2:
        raise ValueError(f'Arch package lacks bounded regular metadata at {name}')
    with source.extractfile(member) as stream:
        data = stream.read()
    value = load_json(data)
    if not isinstance(value, dict):
        raise ValueError(f'Arch metadata must be an object at {name}')
    return value, hashlib.sha256(data).hexdigest()


def _provenance(source, members, manifest):
    def read(name):
        return _metadata(source, members, name)[0]

    files = manifest['files']
    rust = read(PROVENANCE + 'rust-binaries.json')
    notices = read(LICENSES + 'rust/packages.json')
    vera = read(PROVENANCE + 'veracrypt-userspace/artifact-manifest.json')
    revisions = {digest(record['source_commit'], git=True) for record in (manifest, rust, notices, vera)
                 if record.get('source_commit') is not None}
    if len(revisions) > 1:
        raise ValueError('Arch package has conflicting embedded product revisions')
    if (rust['backend'] != 'binaries' or sorted(notices['products']) != sorted(PRODUCTS)
            or not notices['packages'] or vera['backend'] != 'veracrypt-userspace'):
        raise ValueError('Arch release lacks product provenance or license notices')
    for product in PRODUCTS:
        if rust['files'][product]['sha256'] != files['bin/' + product]['sha256']:
            raise ValueError('Arch product differs from its build provenance')
    rust_files = {key.removeprefix(LICENSES + 'rust/'): value for key, value in files.items()
                  if key.startswith(LICENSES + 'rust/')}
    if rust['rust_notices']['files'] != rust_files:
        raise ValueError('Arch Rust license inventory differs from provenance')
    for backend in ('cryfs', 'gocryptfs'):
        record = read(PROVENANCE + backend + '.json')
        prefix = LICENSES + backend + '/'
        licenses = {key.removeprefix(prefix): value['sha256'] for key, value in files.items() if key.startswith(prefix)}
        if (record['backend'] != backend or record['sha256'] != files[BACKENDS + backend]['sha256']
                or not licenses or record['license_files'] != licenses):
            raise ValueError(f'Arch {backend} provenance mismatch')
    vera_files = vera['files']
    if not {'lurker-veracrypt', 'lurker-veracrypt-create', 'private-libraries.json',
            'creator-source.json', 'userspace-crypto-source.json', 'licenses/VeraCrypt.txt'} <= vera_files.keys():
        raise ValueError('incomplete Arch VeraCrypt engine or notices')
    allowed = {BACKENDS + name for name in ('cryfs', 'gocryptfs', 'private-libraries.json')}
    allowed.update(PROVENANCE + name for name in ('cryfs.json', 'gocryptfs.json', 'rust-binaries.json',
                                                 'veracrypt-userspace/artifact-manifest.json'))
    allowed.update(LICENSES + name for name in ('LURKER-LICENSE', 'fonts/InterTight-OFL.txt',
                                               'fonts/JetBrainsMono-OFL.txt', 'fonts/README.md'))
    allowed.update('bin/' + name for name in PRODUCTS)
    for name, record in vera_files.items():
        evidence_path(name)
        if name.startswith('licenses/'):
            key = LICENSES + 'veracrypt-userspace/' + name.removeprefix('licenses/')
        elif name.endswith('.json'):
            key = PROVENANCE + 'veracrypt-userspace/' + name
        elif name.startswith('lib/') or name in ('lurker-veracrypt', 'lurker-veracrypt-create'):
            key = BACKENDS + name
        else:
            raise ValueError(f'unexpected Arch VeraCrypt component: {name}')
        allowed.add(key)
        if record != files[key] or name == 'private-libraries.json' and record != files[BACKENDS + name]:
            raise ValueError(f'Arch VeraCrypt provenance mismatch for {name}')
    if not allowed <= files.keys() or any(key not in allowed and not key.startswith(
            (CRYPTO, LICENSES + 'rust/', LICENSES + 'cryfs/', LICENSES + 'gocryptfs/')) for key in files):
        raise ValueError('incomplete or unexpected Arch private components')
    crypto = read(CRYPTO + 'manifest.json')
    if any(record['os'] != 'Linux' or record['architecture'] != 'x86_64' for record in (rust, vera, crypto)):
        raise ValueError('Arch component has the wrong native identity')
    expected = {}
    for key in files:
        if key.startswith(CRYPTO) and key != CRYPTO + 'manifest.json':
            target = resolve_bundled_dependency(key, members, set())
            expected[key.removeprefix(CRYPTO)] = files[target]['sha256']
    if not {'runtime/bin/java', 'runtime/lib/modules', 'runtime/lib/server/libjvm.so'} <= expected.keys():
        raise ValueError('incomplete Arch private Java runtime')
    if (crypto['backend'] != 'cryptomator' or crypto['files'] != expected
            or files[CRYPTO + 'lurker-cryptomator'].get('executable') is not True):
        raise ValueError('Arch Cryptomator payload differs from its manifest')
    return next(iter(revisions), None)


def _expectations(source):
    members = {}
    for index, member in enumerate(source):
        name = evidence_path(member.name.removeprefix('./'))
        if index >= 250000 or not name.isprintable() or len(name) > 4096:
            raise ValueError('Arch member count or path exceeds its bounds')
        if name.startswith(ROOT):
            key = name.removeprefix(ROOT)
            if key in members:
                raise ValueError(f'duplicate Arch payload path: {name}')
            members[key] = member
    source.fileobj.seek(source.offset)
    end = source.fileobj.read(1024)
    if end != bytes(1024) or any(block.strip(b'\0') for block in iter(lambda: source.fileobj.read(65536), b'')):
        raise ValueError('Arch tar end records are missing or followed by unrelated bytes')
    manifest, sha = _metadata(source, members, MANIFEST)
    if (type(manifest['schema']) is not int or manifest['schema'] != 1 or manifest['os'] != 'Linux'
            or manifest['architecture'] != 'x86_64' or not manifest['desktop_runtime']
            or sorted(sequence(manifest['selected_backends'], text, unique=True)) != BACKEND_NAMES):
        raise ValueError('Arch package lacks the required Linux x86_64 release profile')
    if MANIFEST in manifest['files']:
        raise ValueError('Arch manifest contains a self-reference')
    files = {ROOT + evidence_path(name): value for name, value in manifest['files'].items()}
    files[ROOT + MANIFEST] = {'sha256': sha, 'executable': False}
    for name, value in ASSETS.items():
        files[name] = {'sha256': value, 'executable': False}
    for product in ('lurker', 'lurker-desktop'):
        files['usr/bin/' + product] = {'symlink': '../lib/lurker/bin/' + product}
    validate_files(files)
    for name, member in members.items():
        base = PurePosixPath(name).name
        if HOST_FUSE.fullmatch(base) or base in {'lurker-fs', 'lklfuse'}:
            raise ValueError(f'forbidden Arch private member: {name}')
        if member.issym():
            resolve_bundled_dependency(name, members, set())
    return files, members, manifest


def _inspect(archive, product_commit):
    with tarfile.open(archive, 'r:') as source:
        files, members, manifest = _expectations(source)
        # The existing auditor verifies all actual hashes, permissions, links,
        # controls and mtree against this fixed layout and embedded inventory.
        observed = archive_inventory(archive, files)
        directories = {str(parent) for name in files for parent in PurePosixPath(name).parents if parent.parts}
        if sorted(directories) != observed['directories']:
            raise ValueError('Arch directory inventory differs from the installation paths')
        commit = _provenance(source, members, manifest)
        if commit is not None and product_commit is not None and commit != product_commit:
            raise ValueError('Arch embedded revision differs from the declared product commit')
        floor = inspect_runtime(source, members, manifest)
    controls = observed['controls']
    package = parse_metadata(controls['.PKGINFO'], PKG_FIELDS, {'depend'})
    version = package['pkgver'][0].removesuffix('-1')
    inspect_metadata(controls['.PKGINFO'], controls['.BUILDINFO'], version, 'x86_64', floor, observed['payload_bytes'])
    native = {'architecture': 'x86_64', 'distribution': 'arch', 'glibc_floor': floor}
    return {'version': version, 'files': files, 'native': native, 'product_commit': commit}


def inspect_package(path, identity, scratch, *, product_commit=None):
    """Use the verified worker identity and private scratch space for one input."""
    if (identity.host_id, identity.system, identity.distribution, identity.arch) != ('archlinux', 'Linux', 'arch', 'x86_64'):
        raise ValueError('Arch package requires the Arch Linux x86_64 target')
    try:
        if product_commit is not None:
            digest(product_commit, git=True)
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= 8 * 1024**3:
            raise ValueError('Arch input must be one bounded regular file without links')
        administrator_file(ZSTD)
        administrator_file('/usr/bin/prlimit')
        # Limit the decompressor itself so a hostile stream cannot fill the
        # workspace before the native query checks its output.
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            fd = stream.fileno()
            if not os.path.samestat(before, os.fstat(fd)) or stream.peek(4)[:4] != b'\x28\xb5\x2f\xfd':
                raise ValueError('Arch input changed or lacks the zstd frame header')
            argv = ['/usr/bin/prlimit', '--fsize=8589934592', '--', ZSTD, '--force', '--decompress', '--stdout', f'/proc/self/fd/{fd}']
            result = native_query(scratch, 'archive', argv, pass_fds=(fd,))
        archive = Path(result['stdout']['path'])
        try:
            if result['exit'] != 0 or result['stderr']['bytes']:
                raise ValueError('Arch zstd decompression failed or produced diagnostics')
            after = path.lstat()
            if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
                raise ValueError('Arch package changed during decompression')
            return _inspect(archive, product_commit)
        finally:
            archive.unlink()
    except (OSError, EOFError, tarfile.TarError, zlib.error, KeyError, TypeError, AttributeError, IndexError, RecursionError) as error:
        raise ValueError(f'invalid Arch package or unavailable inspection prerequisite: {error}') from error
