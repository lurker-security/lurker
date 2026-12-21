"""Inspect a supplied NetBSD pkgsrc TGZ without extracting or running its payload."""

from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
import hashlib
from pathlib import Path
import re
import stat
import struct
import tarfile
import zlib

from .desktop_assets import verify_desktop
from lurker_lab.common.records import sha256_file

from lurker_lab.common.recipes.release_profile import BSD_FILESYSTEM_TOOLS
from lurker_lab.suites.bundles import load_json

from lurker_lab.common.formats.elf_libraries import dynamic_strings, elf_library_names
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.suites.netbsd.netbsd_context import NATIVE_TOOLS
from lurker_lab.suites.netbsd.netbsd_guard import root_path
from lurker_lab.common.recipes.netbsd_inputs import dependency_paths
from lurker_lab.common.formats.netbsd_metadata import PREFIX, inspect_build_info, inspect_plist
from lurker_lab.common.formats.netbsd_package import CONTROLS, archive_inventory
from lurker_lab.common.recipes.pkg_inputs import DISPLAY
from lurker_lab.suites.schema import digest, evidence_path, fields
from lurker_lab.common.formats.unix_stage import (MANIFEST, PRODUCTS, NETBSD_LIBS, NETBSD_PRIVATE,
                                                  NETBSD_PROVIDERS, NETBSD_NOTICE, check_netbsd_providers)


LOADER = '/usr/libexec/ld.elf_so'
LIBRARIES = {'/lib', '/usr/lib', '/usr/pkg/lib', '/usr/X11R7/lib'}


def executable_dependencies(data, soname=None):
    """Read the ELF interpreter and search paths alongside the actual DT_NEEDED set."""
    libraries = elf_library_names(data)
    if (not libraries or not libraries['needed'] or data[7] not in (0, 2)
            or int.from_bytes(data[16:18], 'little') not in (2, 3)):
        raise ValueError('expected a dynamic NetBSD amd64 executable')
    # elf_library_names has checked the program headers and dynamic table bounds.
    start = int.from_bytes(data[32:40], 'little')
    count = int.from_bytes(data[56:58], 'little')
    interpreters, loads, paths, strings = [], [], [], {}
    for index in range(count):
        kind, _, offset, address, _, size, _, _ = struct.unpack_from('<IIQQQQQQ', data, start + index * 56)
        if kind == 1:
            loads.append((offset, address, size))
        elif kind == 3:
            if size != len(LOADER) + 1:
                raise ValueError('unexpected NetBSD interpreter size')
            interpreters.append(data[offset:offset + size])
        elif kind == 2:
            for tag, value in struct.iter_unpack('<qQ', data[offset:offset + size]):
                if tag == 0:
                    break
                if tag in (5, 10):
                    strings[tag] = value
                if tag in (15, 29):
                    paths.append(value)
    if soname is not None:
        if interpreters or paths or libraries['soname'] != soname or int.from_bytes(data[16:18], 'little') != 3:
            raise ValueError('invalid private NetBSD provider ELF')
        return set(libraries['needed'])
    if interpreters != [LOADER.encode() + b'\0']:
        raise ValueError('NetBSD executable requires its native interpreter')
    if paths:
        table = dynamic_strings(data, loads, strings[5], strings[10])
        for offset in paths:
            end = table.find(b'\0', offset)
            if not 0 < end - offset <= 4096 or not set(table[offset:end].decode('ascii').split(':')) <= LIBRARIES:
                raise ValueError('unsafe NetBSD ELF library search path')
    return set(libraries['needed']) | {LOADER}


CRYFS = 'libexec/lurker/backends/cryfs'
PROGRAMS = {'bin/' + name for name in PRODUCTS} | {CRYFS, NETBSD_PRIVATE + 'perfused'}
PROVIDERS = {NETBSD_PRIVATE + name for name in NETBSD_LIBS}
BINARIES = PROGRAMS | PROVIDERS
PRIVATE_LINKS = {
    CRYFS: {'librefuse.so.2', 'libpuffs.so.2'},
    NETBSD_PRIVATE + 'perfused': {'libperfuse.so.0', 'libpuffs.so.2'},
    NETBSD_PRIVATE + 'librefuse.so.2': {'libpuffs.so.2'},
    NETBSD_PRIVATE + 'libperfuse.so.0': {'libpuffs.so.2'},
}
RUST = 'share/lurker/provenance/rust-binaries.json'
ENGINE = 'share/lurker/provenance/cryfs.json'
LICENSES = 'share/lurker/licenses/'
NOTICES = LICENSES + 'rust/packages.json'
HOST_TOOLS = {name: '/sbin/' + name for name in ('cgdconfig', 'mount', 'newfs', 'umount')}
HOST_TOOLS.update({path.rsplit('/', 1)[1]: path for path in BSD_FILESYSTEM_TOOLS['NetBSD']})
HOST_TOOLS['vnconfig'] = '/usr/sbin/vnconfig'
HOST_TOOLS['ntfs-3g'] = '/usr/pkg/bin/ntfs-3g'
HOST_TOOLS.update({name: '/usr/pkg/sbin/' + name for name in ('mkntfs', 'mkexfatfs', 'exfatfsck', 'mount.exfat-fuse')})


def check_runtime(manifest, programs):
    if (manifest['host_tools'] != HOST_TOOLS or not isinstance(manifest['native_dependencies'], list)
            or set(manifest['desktop_runtime']['display_sessions']['X11']['libraries']) != {'lib' + name for name in DISPLAY}):
        raise ValueError('NetBSD host tools or desktop libraries differ from the required runtime')
    declared, external, targets = {}, {}, set()
    for item in manifest['native_dependencies']:
        fields(item, 'file bundled dependencies')
        name = item['file']
        if name in declared or item['bundled'] is not (name in BINARIES) or not isinstance(item['dependencies'], list):
            raise ValueError('NetBSD runtime inventory repeats or misidentifies a binary')
        declared[name] = set()
        for dep in item['dependencies']:
            library, path = dep['name'], dep['path']
            if library in NETBSD_LIBS:
                if (library not in PRIVATE_LINKS.get(name, set()) or library in declared[name]
                        or dep['bundled'] is not True or path != NETBSD_PRIVATE + library
                        or dep['sha256'] != manifest['files'][path]['sha256']):
                    raise ValueError('unexpected NetBSD private library binding')
                declared[name].add(library)
                continue
            if dep['bundled'] is not False or library in declared[name]:
                raise ValueError('unexpected bundled or duplicate NetBSD library')
            if library == LOADER:
                if path != '/libexec/ld.elf_so':
                    raise ValueError('unexpected NetBSD runtime loader')
            elif (re.fullmatch(r'lib[A-Za-z0-9_+.-]+\.so(?:\.[0-9]+)*', library) is None
                  or str(Path(path).parent) not in LIBRARIES or str(Path(path)) != path
                  or re.fullmatch(re.escape(library) + r'(?:\.[0-9]+)*', Path(path).name) is None):
                raise ValueError('unsafe NetBSD runtime library name or location')
            if external.setdefault(library, (path, digest(dep['sha256']))) != (path, dep['sha256']):
                raise ValueError('conflicting NetBSD runtime library records')
            declared[name].add(library)
    for name, needed in programs.items():
        if declared.get(name) != needed or (needed & NETBSD_LIBS) != PRIVATE_LINKS.get(name, set()):
            raise ValueError('NetBSD dependency inventory differs from ELF requirements for ' + name)
    for name in declared.keys() - BINARIES:
        library = LOADER if name == LOADER else Path(name).name
        if library not in external or name != (LOADER if library == LOADER else str(Path(external[library][0]).parent / library)):
            raise ValueError('NetBSD dependency closure has an unexpected library')
        targets.add(library)
    if targets != external.keys() or not any(name.startswith('librefuse.so.') for name in programs[CRYFS]) or any(
            name.startswith(('libfuse', 'libperfuse')) for name in external):
        raise ValueError('incomplete NetBSD runtime or incorrect CryFS ReFUSE linkage')


def check_provenance(manifest, rust, engine, notices, inventory):
    commits = {digest(item['source_commit'], git=True) for item in (manifest, rust, notices)
               if item.get('source_commit') is not None}
    if len(commits) > 1:
        raise ValueError('NetBSD source revisions disagree')
    if (rust['backend'] != 'binaries' or rust['os'] != 'NetBSD' or rust['architecture'] != 'amd64'
            or sorted(notices['products']) != sorted(PRODUCTS) or not notices['packages']
            or rust['files'] != {name: {'sha256': inventory['bin/' + name]['sha256']} for name in PRODUCTS}):
        raise ValueError('NetBSD Rust product provenance differs from the package')
    native = engine['native_build']
    if (engine['backend'] != 'cryfs' or engine['target'] != {'os': 'NetBSD', 'machine': 'amd64'}
            or engine['sha256'] != inventory[CRYFS]['sha256'] or native['fuse_api'] != 29
            or native['fuse_provider'] != 'NetBSD base ReFUSE' or native['fuse_entrypoint'] != '__fuse_main'):
        raise ValueError('NetBSD CryFS provenance differs from the required engine')
    expected = {RUST, ENGINE, NETBSD_PROVIDERS, NETBSD_NOTICE, LICENSES + 'LURKER-LICENSE', LICENSES + 'fonts/README.md',
                LICENSES + 'fonts/InterTight-OFL.txt', LICENSES + 'fonts/JetBrainsMono-OFL.txt'}
    rust_files = rust['rust_notices']['files']
    if set(rust_files) != {'packages.json'} | {pkg['name'] + '-' + pkg['version'] + '/' + name
                                              for pkg in notices['packages'] for name in pkg['notices']}:
        raise ValueError('NetBSD Rust license list is incomplete')
    for name, record in rust_files.items():
        path = LICENSES + 'rust/' + name
        if record != inventory[path]:
            raise ValueError('NetBSD Rust license differs from its provenance')
        expected.add(path)
    if 'LICENSE.txt' not in engine['license_files']:
        raise ValueError('missing NetBSD CryFS license')
    for name, sha in engine['license_files'].items():
        path = LICENSES + 'cryfs/' + name
        if inventory[path]['sha256'] != digest(sha):
            raise ValueError('NetBSD CryFS license differs from its provenance')
        expected.add(path)
    expected.update(verify_desktop(inventory))
    # check_netbsd_providers already matched these files to the build record.
    expected.update(name for name in inventory if name.startswith("share/lurker/sources/netbsd-fuse/"))
    if "share/lurker/lurker_runtime" in inventory:
        expected.add("share/lurker/lurker_runtime")
    if inventory.keys() != expected | BINARIES:
        raise ValueError('NetBSD payload differs from the approved program and notice set')
    return next(iter(commits), None)


def inspect_archive(path):
    """Derive expectations from the embedded manifest, then audit the full native stream."""
    metadata, programs, total = {}, {}, 0
    with tarfile.open(path, 'r:gz') as source:
        for index, member in enumerate(source):
            name = evidence_path(member.name)
            total += member.size
            if (not member.isfile() or member.sparse is not None or member.linkname
                    or not 0 < member.size <= 512 * 1024**2 or total > 8 * 1024**3 or index >= 250004):
                raise ValueError('invalid NetBSD archive member type or size for ' + name)
            if name in BINARIES:
                with source.extractfile(member) as stream:
                    programs[name] = executable_dependencies(stream.read(), Path(name).name if name in PROVIDERS else None)
            elif name in {MANIFEST, RUST, ENGINE, NOTICES, NETBSD_PROVIDERS}:
                if member.size > 16 * 1024**2:
                    raise ValueError('oversized NetBSD metadata ' + name)
                with source.extractfile(member) as stream:
                    data = stream.read()
                metadata[name] = load_json(data)
                if name == MANIFEST:
                    manifest_sha = hashlib.sha256(data).hexdigest()
            elif (name not in CONTROLS and name not in DESKTOP_PATHS and name != "share/lurker/lurker_runtime"
                  and not name.startswith((LICENSES, "share/lurker/sources/netbsd-fuse/"))):
                raise ValueError('unexpected NetBSD package member ' + name)
    manifest = metadata[MANIFEST]
    if (type(manifest['schema']) is not int or manifest['schema'] != 1 or manifest['os'] != 'NetBSD'
            or manifest['architecture'] != 'amd64' or sorted(manifest['selected_backends']) != ['cgd', 'cryfs']
            or manifest['bundled_artifacts'] != ['cryfs'] or programs.keys() != BINARIES):
        raise ValueError('NetBSD package requires the amd64 CGD and CryFS profile')
    inventory = manifest['files']
    if any(record['executable'] is not (name in PROGRAMS) for name, record in inventory.items()):
        raise ValueError('unexpected NetBSD executable permissions')
    files = {PREFIX + name: record for name, record in inventory.items()}
    files[PREFIX + MANIFEST] = {'sha256': manifest_sha, 'executable': False}
    actual = archive_inventory(path, files)
    controls = actual['controls']
    description = controls['+DESC'].decode('utf-8')
    if controls['+COMMENT'] != b'Encrypted storage manager' or not description or '\0' in description or '\r' in description:
        raise ValueError('invalid NetBSD package description')
    info = dict(line.split('=', 1) for line in controls['+BUILD_INFO'].decode().splitlines())
    build = inspect_build_info(controls['+BUILD_INFO'], info['OS_VERSION'], 'x86_64', info['PKGTOOLS_VERSION'])
    rows = controls['+CONTENTS'].decode().splitlines()
    version = rows[0].removeprefix('@name lurker-')
    dependencies = sorted(line[8:] for line in rows if line.startswith('@blddep '))
    inspect_plist(controls['+CONTENTS'], files, version, dependencies, actual['native_md5'])
    check_netbsd_providers(manifest, metadata[NETBSD_PROVIDERS])
    check_runtime(manifest, programs)
    commit = check_provenance(manifest, metadata[RUST], metadata[ENGINE], metadata[NOTICES], inventory)
    return version, files, commit, manifest, build, dependencies


def verify_libraries(manifest):
    """Check the actual library aliases and transitive dependencies without ldd."""
    targets = {dep['name']: dep['path'] for item in manifest['native_dependencies'] for dep in item['dependencies']}
    for item in manifest['native_dependencies']:
        if item['bundled']:
            continue
        name = item['file']
        library = LOADER if name == LOADER else Path(name).name
        path = root_path(targets[library])
        if Path(name).resolve(strict=True) != path or path.stat().st_size > 512 * 1024**2:
            raise ValueError('NetBSD library alias changed or file is oversized: ' + name)
        info = elf_library_names(path.read_bytes())
        if not info or set(info['needed']) != {dep['name'] for dep in item['dependencies']}:
            raise ValueError('NetBSD library dependency mismatch: ' + name)


def observe_context(identity, scratch, manifest, build, dependencies):
    counter = 0

    def query(*argv):
        nonlocal counter
        counter += 1
        root_path(argv[0])
        result = native_query(scratch, 'netbsd-input-' + str(counter), list(argv), timeout=30, limit=1024**2)
        if result['exit'] != 0 or result['stderr']['bytes']:
            raise ValueError('NetBSD runtime observation failed: ' + ' '.join(argv))
        return Path(result['stdout']['path']).read_text(encoding='utf-8').strip()

    tools = {name: sha256_file(root_path(name)) for name in NATIVE_TOOLS}
    database = str(root_path(query('/usr/sbin/pkg_admin', 'config-var', 'PKG_DBDIR'), True))
    refcount = str(root_path(query('/usr/sbin/pkg_admin', 'config-var', 'PKG_REFCOUNT_DBDIR'), True))
    if query('/usr/bin/uname', '-p') != build['architecture']:
        raise ValueError('NetBSD processor differs from the package architecture')
    paths = dependency_paths(manifest)
    verify_libraries(manifest)
    owners = set()
    for name, record in sorted(paths.items()):
        root_path(record['path'])
        if record['privileged_hash']:
            if name != '/usr/pkg/bin/sudo' or record['path'] != name or identity.sudo != name:
                raise ValueError('NetBSD privileged checksum requires the fixed native sudo path')
            value = query(name, '-n', '/usr/bin/cksum', '-a', 'sha256', name)
            match = re.fullmatch(r'SHA256 \(/usr/pkg/bin/sudo\) = ([0-9a-f]{64})', value)
            if not match:
                raise ValueError('invalid NetBSD sudo checksum output')
            record['sha256'] = match[1]
        record['owner'] = None
        if name.startswith('/usr/pkg/'):
            owner = query('/usr/sbin/pkg_info', '-K', database, '-Fe', name)
            if owner not in dependencies:
                raise ValueError('NetBSD dependency owner differs for ' + name)
            record['owner'] = owner
            owners.add(owner)
    if sorted(owners) != dependencies:
        raise ValueError('NetBSD package has undeclared or unverified dependency owners')
    for owner in dependencies:
        if query('/usr/sbin/pkg_info', '-K', database, '-e', owner) != owner:
            raise ValueError('NetBSD runtime dependency is not registered: ' + owner)
    if any(sha256_file(root_path(name)) != value for name, value in tools.items()):
        raise ValueError('NetBSD package tools changed during inspection')
    return {'schema': 1, 'system': 'NetBSD', 'release': identity.release, 'architecture': build['architecture'],
            'pkgtools_version': build['pkgtools_version'], 'database': database, 'refcount_database': refcount,
            'dependencies': dependencies, 'paths': paths, 'native_tools': tools}


def inspect_package(path, identity, scratch, *, product_commit=None):
    """Inspect the assigned TGZ and bind its verified inventory to this worker."""
    if (identity.host_id, identity.system, identity.arch) != ('netbsd', 'NetBSD', 'amd64'):
        raise ValueError('NetBSD package requires its assigned NetBSD amd64 target')
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= 8 * 1024**3:
            raise ValueError('expected a single bounded regular NetBSD package')
        version, files, commit, manifest, build, dependencies = inspect_archive(path)
        if product_commit is not None and commit is not None and commit != product_commit:
            raise ValueError('NetBSD embedded revision differs from the assignment')
        context = observe_context(identity, scratch, manifest, build, dependencies)
        after = path.lstat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('NetBSD package changed during inspection')
    except (AttributeError, KeyError, TypeError, IndexError, OSError, EOFError, tarfile.TarError, zlib.error,
            RecursionError, OverflowError, struct.error) as error:
        raise ValueError(f'NetBSD package inspection failed ({type(error).__name__}): {error}') from error
    native = {key: build[key] for key in ('architecture', 'release', 'pkgtools_version')}
    native.update(dependencies=dependencies, source_commit=commit, native=context)
    return {'version': version, 'files': files, 'native': native, 'product_commit': commit}
