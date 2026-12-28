"""Validate Arch package metadata without evaluating package build code."""

import re

from lurker_build.common.validation import digest


DEPENDENCIES = {'argon2', 'device-mapper', 'json-c', 'libgcrypt', 'util-linux-libs',
                'e2fsprogs', 'xfsprogs', 'ntfs-3g', 'ntfsprogs', 'exfatprogs', 'dosfstools',
                'cryptsetup', 'btrfs-progs', 'util-linux', 'fuse2', 'fuse3', 'gcc-libs', 'fontconfig', 'ttf-dejavu',
                'libx11', 'libxcursor', 'libxi', 'libxcb', 'libxkbcommon', 'libxkbcommon-x11', 'wayland', 'sudo'}
PKG_FIELDS = {'pkgname', 'pkgbase', 'xdata', 'pkgver', 'pkgdesc', 'url', 'builddate', 'packager', 'size', 'arch', 'license', 'depend'}
BUILD_FIELDS = {'format', 'pkgname', 'pkgbase', 'pkgver', 'pkgarch', 'pkgbuild_sha256sum', 'packager', 'builddate',
                'builddir', 'startdir', 'buildtool', 'buildtoolver', 'buildenv', 'options', 'installed'}


def parse_metadata(data, allowed, repeated):
    if not isinstance(data, bytes) or not 0 < len(data) <= 1024**2 or b'\0' in data or b'\r' in data:
        raise ValueError('Arch metadata is empty, oversized or contains ambiguous separators')
    result = {}
    for line in data.decode('utf-8', errors='strict').split('\n'):
        if not line or line.startswith('#'):
            continue
        if len(line) > 16384 or any(ord(char) < 32 for char in line) or ' = ' not in line:
            raise ValueError('Arch metadata has a malformed field or control character')
        name, value = line.split(' = ', 1)
        if name not in allowed or name in result and name not in repeated:
            raise ValueError('Arch metadata has an unknown or repeated scalar field')
        result.setdefault(name, []).append(value)
    return result


def inspect_metadata(pkg_data, build_data, version, architecture, glibc_floor, payload_bytes):
    if (not isinstance(version, str) or re.fullmatch(r'[0-9][0-9A-Za-z.+_]*', version) is None
            or architecture not in {'x86_64', 'aarch64'} or not isinstance(glibc_floor, str)
            or re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', glibc_floor) is None
            or type(payload_bytes) is not int or not 0 < payload_bytes <= 8 * 1024**3):
        raise ValueError('Arch metadata inspection lacks a valid fixed version, architecture, libc floor or size')
    package = parse_metadata(pkg_data, PKG_FIELDS, {'depend'})
    required = PKG_FIELDS - {'url'}
    if not required <= package.keys():
        raise ValueError('Arch metadata omits a required identity or dependency field')
    identity = {'pkgname': ['lurker'], 'pkgbase': ['lurker'], 'xdata': ['pkgtype=pkg'], 'pkgver': [version + '-1'],
                'arch': [architecture], 'license': ['GPL-3.0-only'], 'size': [str(payload_bytes)]}
    if any(package.get(name) != value for name, value in identity.items()):
        raise ValueError('Arch package identity or installed byte count differs from the fixed candidate')
    dependencies = DEPENDENCIES | {'glibc>=' + glibc_floor}
    if set(package['depend']) != dependencies or len(package['depend']) != len(dependencies):
        raise ValueError('Arch package dependencies differ from the fixed runtime requirements')
    if not package['pkgdesc'][0] or not package['packager'][0] or not re.fullmatch('[0-9]{1,20}', package['builddate'][0]):
        raise ValueError('Arch package description, packager or build date is invalid')
    if not 0 < int(package['builddate'][0]) < 2**63:
        raise ValueError('Arch package build date is outside its bounds')
    build = parse_metadata(build_data, BUILD_FIELDS, {'buildenv', 'options', 'installed'})
    if not BUILD_FIELDS <= build.keys():
        raise ValueError('Arch build metadata omits its native build context')
    expected_build = {'format': ['2'], 'pkgname': ['lurker'], 'pkgbase': ['lurker'], 'pkgver': [version + '-1'],
                      'pkgarch': [architecture], 'buildtool': ['makepkg'], 'packager': package['packager'], 'builddate': package['builddate']}
    if any(build.get(name) != value for name, value in expected_build.items()):
        raise ValueError('Arch build context differs from its package identity')
    digest(build['pkgbuild_sha256sum'][0])
    if not build['buildtoolver'][0] or any(not build[name][0].startswith('/') for name in ('builddir', 'startdir')):
        raise ValueError('Arch build metadata lacks its tool version or complete build paths')
    return {'name': 'lurker', 'version': version + '-1', 'architecture': architecture, 'bytes': payload_bytes,
            'dependencies': sorted(dependencies), 'pkgbuild_sha256': build['pkgbuild_sha256sum'][0],
            'buildtool': 'makepkg', 'buildtool_version': build['buildtoolver'][0], 'builddate': int(package['builddate'][0])}
