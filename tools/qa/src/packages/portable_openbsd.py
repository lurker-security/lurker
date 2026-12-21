"""Read a supplied OpenBSD TGZ without extracting files or executing its code."""

import hashlib
import platform
import re
import stat
import struct
import tarfile
import zlib

from .desktop_assets import verify_desktop
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.recipes.release_profile import BSD_FILESYSTEM_TOOLS
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.formats.elf_libraries import elf_library_names
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.openbsd_guard import root_path
from lurker_lab.common.recipes.openbsd_inputs import observe_inputs
from lurker_lab.common.formats.openbsd_metadata import PREFIX, inspect_plist
from lurker_lab.common.formats.openbsd_package import archive_inventory, raw_headers
from lurker_lab.suites.schema import digest, fields
from lurker_lab.common.formats.unix_stage import MANIFEST, PRODUCTS


RUST = 'share/lurker/provenance/rust-binaries.json'
NOTICES = 'share/lurker/licenses/rust/packages.json'
CRYFS = 'share/lurker/provenance/cryfs.json'
VERACRYPT = 'share/lurker/provenance/veracrypt-bsd/bsd-veracrypt-source.json'
CRYFS_BIN = 'libexec/lurker/backends/cryfs'
VERACRYPT_BIN = 'libexec/lurker/backends/lurker-veracrypt-bsd'
EXECUTABLES = {'bin/' + name for name in PRODUCTS} | {CRYFS_BIN, VERACRYPT_BIN}
LOADER = '/usr/libexec/ld.so'


def _libraries(data):
    info = elf_library_names(data)
    if not info or data[7] != 12 or data[16:18] not in (b'\x02\0', b'\x03\0') or not info['needed']:
        raise ValueError('expected a dynamically linked OpenBSD amd64 executable')
    offset = struct.unpack_from('<Q', data, 32)[0]
    count = struct.unpack_from('<H', data, 56)[0]
    interpreters = []
    for index in range(count):
        kind, _, start, _, _, size = struct.unpack_from('<IIQQQQ', data, offset + index * 56)
        if kind == 3:  # PT_INTERP
            interpreters.append(data[start:start + size])
        if kind == 2:  # PT_DYNAMIC
            for tag, _ in struct.iter_unpack('<QQ', data[start:start + size]):
                if tag in {15, 29}:  # DT_RPATH / DT_RUNPATH
                    raise ValueError('OpenBSD executable overrides the native library search path')
    if interpreters != [LOADER.encode() + b'\0']:
        raise ValueError('OpenBSD executable has a different native loader')
    return set(info['needed']) | {LOADER}


def _runtime(metadata, needed):
    manifest = metadata[MANIFEST]
    tools = ('bioctl', 'disklabel', 'mount', 'newfs', 'umount', 'vnconfig')
    expected = {name: '/sbin/' + name for name in tools}
    expected.update({path.rsplit('/', 1)[1]: path for path in BSD_FILESYSTEM_TOOLS['OpenBSD']})
    if manifest['host_tools'] != expected:
        raise ValueError('OpenBSD package has missing or unexpected native tool paths')
    if not isinstance(manifest['native_dependencies'], list) or len(manifest['native_dependencies']) > 10000:
        raise ValueError('invalid or excessive OpenBSD native dependency list')
    external, seen = {}, set()
    for item in manifest['native_dependencies']:
        fields(item, 'file bundled dependencies')
        name = item['file']
        if name in seen or item['bundled'] is not (name in EXECUTABLES) or not isinstance(item['dependencies'], list):
            raise ValueError('invalid OpenBSD native dependency inventory')
        seen.add(name)
        libraries = set()
        for dep in item['dependencies']:
            library, path = dep['name'], dep['path']
            if (dep['bundled'] is not False or library in libraries or
                    not (library == path == LOADER or
                         re.fullmatch(r'lib[A-Za-z0-9_+.\-]+\.so\.[0-9]+\.[0-9]+', library)
                         and path in ('/usr/lib/' + library, '/usr/local/lib/' + library))):
                raise ValueError('invalid OpenBSD native library name or path')
            libraries.add(library)
            if external.setdefault(path, digest(dep['sha256'])) != dep['sha256']:
                raise ValueError('conflicting OpenBSD runtime library hashes')
        if name in EXECUTABLES and libraries != needed[name]:
            raise ValueError('OpenBSD native dependency inventory differs from executable: ' + name)
    if seen != EXECUTABLES | external.keys():
        raise ValueError('incomplete OpenBSD native dependency inventory')
    for engine, binary, provenance in (('cryfs', CRYFS_BIN, CRYFS), ('veracrypt-bsd', VERACRYPT_BIN, VERACRYPT)):
        fuse = manifest['host_fuse'][engine]
        library, path = fuse['library'], fuse['path']
        if (not re.fullmatch(r'libfuse\.so\.[0-9]+\.[0-9]+', library) or library not in needed[binary]
                or path != '/usr/lib/' + library or fuse['resolved_path'] != path or fuse['api'] != 'fuse2'
                or path not in external or fuse['sha256'] != external[path] or fuse['build_sha256'] != external[path]
                or metadata[provenance]['host_fuse'] != {'api': 'fuse2', 'library': library, 'path': path,
                                                         'sha256': external[path]}):
            raise ValueError('OpenBSD base FUSE requirement differs for ' + engine)


def _provenance(metadata, files):
    manifest, rust, notices = metadata[MANIFEST], metadata[RUST], metadata[NOTICES]
    revision = digest(manifest['source_commit'], git=True)
    if (type(manifest['schema']) is not int or manifest['schema'] != 1 or manifest['os'] != 'OpenBSD'
            or manifest['architecture'] != 'amd64' or not manifest['desktop_runtime']
            or manifest['selected_backends'] != ['cryfs', 'raid1c', 'softraid', 'veracrypt']
            or manifest['bundled_artifacts'] != ['cryfs', 'veracrypt-bsd']):
        raise ValueError('OpenBSD package lacks its native desktop and full backend profile')
    if (rust['source_commit'] != revision or notices['source_commit'] != revision
            or rust['backend'] != 'binaries' or rust['os'] != 'OpenBSD' or rust['architecture'] != 'amd64'
            or sorted(notices['products']) != sorted(PRODUCTS) or not notices['packages']
            or any(rust['files'][p]['sha256'] != files['bin/' + p]['sha256'] for p in PRODUCTS)):
        raise ValueError('OpenBSD Rust provenance differs from the packaged products')
    cryfs, vera = metadata[CRYFS], metadata[VERACRYPT]
    runtime = cryfs['runtime']
    if (cryfs['backend'] != 'cryfs' or cryfs['sha256'] != files[CRYFS_BIN]['sha256']
            or cryfs['native_build']['fuse_provider'] != 'OpenBSD base FUSE'
            or cryfs['native_build']['privilege'] != 'root' or runtime['privilege'] != 'root'
            or runtime['source_kind'] != 'directory' or type(runtime['native_unveil_protocol']) is not int
            or runtime['native_unveil_protocol'] != 1 or vera['backend'] != 'veracrypt'
            or vera['platform'] != 'OpenBSD' or vera['architecture'] != 'amd64'
            or vera['binary_sha256'] != files[VERACRYPT_BIN]['sha256']):
        raise ValueError('OpenBSD private engine provenance or confinement differs')
    licenses = 'share/lurker/licenses/'
    expected = {licenses + 'LURKER-LICENSE', licenses + 'fonts/InterTight-OFL.txt',
                licenses + 'fonts/JetBrainsMono-OFL.txt', licenses + 'fonts/README.md'}
    for name, record in rust['rust_notices']['files'].items():
        path = licenses + 'rust/' + name
        expected.add(path)
        if files[path] != record:
            raise ValueError('OpenBSD Rust license inventory differs')
    for engine, records in (('cryfs', cryfs['license_files']), ('veracrypt-bsd', {
            name.removeprefix('licenses/'): sha for name, sha in vera['files'].items() if name.startswith('licenses/')})):
        required = {'LICENSE.txt'} if engine == 'cryfs' else {'VeraCrypt.txt', 'wxWidgets-LGPL.txt', 'wxWidgets.txt'}
        if not required <= records.keys():
            raise ValueError('OpenBSD private backend notices missing')
        for name, sha in records.items():
            path = licenses + engine + '/' + name
            expected.add(path)
            if files[path] != {'sha256': sha, 'executable': False}:
                raise ValueError('OpenBSD private backend notice differs: ' + path)
    expected.update(verify_desktop(files))
    if "share/lurker/lurker_runtime" in files:
        expected.add("share/lurker/lurker_runtime")
    if set(files) != expected | EXECUTABLES | {CRYFS, VERACRYPT, RUST}:
        raise ValueError('unexpected OpenBSD package payload')
    return revision


def _read_package(path):
    # Bound raw extensions before tarfile can interpret them. The full archive
    # audit below compares the actual bytes with this embedded file inventory.
    raw_headers(path)
    metadata, needed = {}, {}
    with tarfile.open(path, 'r:gz') as source:
        for member in source:
            name = member.name
            if member.linkname:
                raise ValueError('OpenBSD package profile does not include links')
            if name not in EXECUTABLES | {MANIFEST, RUST, NOTICES, CRYFS, VERACRYPT}:
                continue
            limit = 512 if name in EXECUTABLES else 16
            if (name in metadata or name in needed or not member.isfile()
                    or not 0 < member.size <= limit * 1024**2):
                raise ValueError('invalid OpenBSD executable or metadata member: ' + name)
            with source.extractfile(member) as stream:
                data = stream.read()
            if name in EXECUTABLES:
                needed[name] = _libraries(data)
            else:
                metadata[name] = load_json(data)
                if name == MANIFEST:
                    manifest_sha = hashlib.sha256(data).hexdigest()
    manifest = metadata[MANIFEST]
    payload = manifest['files']
    if (not isinstance(payload, dict) or needed.keys() != EXECUTABLES or MANIFEST in payload
            or any(record.get('executable') is not (name in EXECUTABLES) for name, record in payload.items())):
        raise ValueError('OpenBSD package has missing executables, unexpected links or invalid permissions')
    files = {PREFIX + name: record for name, record in payload.items()}
    files[PREFIX + MANIFEST] = {'sha256': manifest_sha, 'executable': False}
    archive = archive_inventory(path, files)
    controls = archive['controls']
    plist = controls['+CONTENTS']
    version = plist.partition(b'\n')[0].decode().removeprefix('@name lurker-')
    dependencies, wantlibs = {}, []
    for line in plist.decode().split('\n'):
        if line.startswith('@depend '):
            key, *values = line[8:].split(':')
            dependencies[key] = values
        elif line.startswith('@wantlib '):
            wantlibs.append(line[9:])
    wantlibs.sort()
    inspect_plist(plist, files, version, 'amd64', dependencies, wantlibs, archive['sizes'], controls['+DESC'])
    revision = _provenance(metadata, payload)
    if any(value.decode() != revision for value in re.findall(rb'Source: ([0-9a-f]+)\.', controls['+DESC'])):
        raise ValueError('OpenBSD package description has a conflicting source revision')
    _runtime(metadata, needed)
    return version, revision, files, manifest, dependencies, wantlibs


class _Observations:
    """Run only the read-only probes used by the native context observer."""

    def __init__(self, scratch):
        self.work = self.source = scratch

    def operation(self, label, argv, directory, environment, *, timeout_seconds):
        result = native_query(self.work, label, argv, timeout_seconds, 1024**2)
        if result['exit'] or result['stderr']['bytes']:
            raise ValueError(f"OpenBSD prerequisite query {label} failed, see {result['stderr']['path']}")
        return {'exit': result['exit'], 'retained': False, 'log': result['stdout']['path']}

    def add_evidence(self, label, value):
        atomic_json(self.work / (label + '.json'), value)


def inspect_package(path, identity, scratch, *, product_commit=None, relink=None):
    """Derive installer inputs from the native file and the current worker."""
    if (identity.host_id != 'openbsd' or identity.arch != 'amd64' or identity.system != 'OpenBSD'
            or platform.system() != identity.system or platform.machine() != identity.arch
            or platform.release() != identity.release or re.fullmatch(r'[0-9]+\.[0-9]+', identity.release) is None):
        raise ValueError('OpenBSD package requires its observed native amd64 host')
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= 8 * 1024**3:
            raise ValueError('expected one bounded regular OpenBSD package without links')
        sha = sha256_file(path)
        version, revision, files, manifest, dependencies, wantlibs = _read_package(path)
        if product_commit is not None and product_commit != revision:
            raise ValueError('OpenBSD package source revision differs from the assignment')
        if identity.sudo != '/usr/local/bin/sudo':
            raise ValueError('OpenBSD package requires the native sudo path')
        root_path(identity.sudo)
        observations = _Observations(scratch)
        archives = None
        if relink and (identity.machine, identity.release) == (relink['machine'], relink['release']):
            archives = relink['archives']
        native = observe_inputs(observations, observations, identity, manifest, recorded_relink=archives)
        if native['dependencies'] != dependencies or native['wantlibs'] != wantlibs:
            raise ValueError('OpenBSD package dependencies or shared libraries differ from installed owners')
        after = path.lstat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or sha256_file(path) != sha:
            raise ValueError('OpenBSD package changed during inspection')
        context = {name: native[name] for name in ('release', 'architecture', 'dependencies', 'wantlibs')}
        return {'version': version, 'files': files, 'product_commit': revision,
                'native': {**context, 'source_commit': revision, 'native': native}}
    except (OSError, TypeError, AttributeError, KeyError, IndexError, EOFError, RecursionError,
            tarfile.TarError, zlib.error, struct.error) as error:
        raise ValueError(f'cannot verify OpenBSD package or runtime: {error}') from error
