"""Read the Arch release's ELF dependencies without loading candidate code."""

import re

from lurker_lab.common.formats.elf_libraries import elf_library_names
from lurker_lab.suites.schema import digest, fields, sequence, text
from lurker_lab.common.formats.unix_stage import PRODUCTS, resolve_bundled_dependency


BACKENDS = 'libexec/lurker/backends/'
CRYPTO = BACKENDS + 'cryptomator/'
REQUIRED = ({'bin/' + name for name in PRODUCTS}
            | {BACKENDS + name for name in ('gocryptfs', 'cryfs', 'lurker-luks', 'lurker-veracrypt', 'lurker-veracrypt-create')}
            | {CRYPTO + 'runtime/bin/java'})
LOADER = '/lib64/ld-linux-x86-64.so.2'


def _external(path):
    # Producer paths are data, never names to open on the test host. Pacman
    # checks the actual installed dependencies separately before installation.
    if not re.fullmatch(r'/(?:usr/)?lib(?:64)?/[A-Za-z0-9_+.-]+\.so(?:\.[0-9]+)*', path):
        raise ValueError('Arch dependency outside the native library directories')


def inspect_runtime(source, members, manifest):
    inventory = manifest['files']
    if any(inventory.get(name, {}).get('executable') is not True for name in sorted(REQUIRED)):
        raise ValueError('Arch package lacks a required executable product, engine or Java runtime')
    binaries = {}
    versions = []
    for item in manifest['native_dependencies']:
        fields(item, 'file bundled dependencies')
        if type(item['bundled']) is not bool or not isinstance(item['dependencies'], list):
            raise ValueError('invalid Arch native dependency inventory')
        if item['bundled']:
            binary = resolve_bundled_dependency(item['file'], members, set())
            if binary in binaries:
                raise ValueError('duplicate Arch native dependency record')
            binaries[binary] = []
        else:
            _external(item['file'])
        for dependency in item['dependencies']:
            name = dependency['name']
            if name not in {LOADER, '/usr/lib/ld-linux-x86-64.so.2'} and not re.fullmatch(
                    r'[A-Za-z0-9_+.-]+\.so(?:\.[0-9]+)*', name):
                raise ValueError('unsafe Arch library name')
            expected = digest(dependency['sha256'])
            if dependency['bundled'] is True:
                target = resolve_bundled_dependency(dependency['path'], members, set())
                if inventory[target].get('sha256') != expected:
                    raise ValueError('Arch bundled library differs from its dependency record')
            elif dependency['bundled'] is False:
                _external(dependency['path'])
            else:
                raise ValueError('invalid Arch library ownership')
            requirements = sequence(dependency['required_versions'], text, unique=True)
            if item['bundled']:
                if name != LOADER:
                    binaries[binary].append(name)
                for version in requirements:
                    if re.fullmatch(r'GLIBC_[0-9]+(?:\.[0-9]+)+', version):
                        versions.append(tuple(map(int, version[6:].split('.'))))

    if not REQUIRED <= binaries.keys() or not versions:
        raise ValueError('incomplete Arch executable or glibc requirements')
    for name, needed in binaries.items():
        member = members[name]
        if not 64 <= member.size <= 512 * 1024**2:
            raise ValueError(f'Arch native file has invalid size: {name}')
        with source.extractfile(member) as stream:
            data = stream.read()
        observed = elf_library_names(data)
        if observed is None or int.from_bytes(data[16:18], 'little') not in {2, 3}:
            raise ValueError(f'expected an x86_64 ELF binary: {name}')
        if observed['needed'] != sorted(needed):
            raise ValueError(f'Arch ELF dependency inventory differs for {name}')
    return '.'.join(map(str, max(versions)))
