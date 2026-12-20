"""Bind a Gentoo repository to a fixed recipe without evaluating its ebuild."""

import hashlib
import re

from lurker_lab.common.validation import digest


REPOSITORY = {'repository/profiles/repo_name': b'lurker-local\n',
              'repository/profiles/categories': b'app-crypt\n',
              'repository/metadata/layout.conf': b'masters = gentoo\nthin-manifests = true\n'}
DEPENDENCIES = ('sys-fs/cryptsetup', 'app-crypt/argon2', 'dev-libs/libgcrypt', 'dev-libs/json-c', 'sys-fs/lvm2',
                'sys-fs/btrfs-progs', 'sys-fs/e2fsprogs', 'sys-fs/xfsprogs', 'sys-fs/ntfs3g',
                'sys-fs/exfatprogs', 'sys-fs/dosfstools', 'sys-apps/util-linux', 'sys-fs/fuse:0',
                'sys-fs/fuse:3', 'app-admin/sudo', 'media-libs/fontconfig', 'media-fonts/dejavu',
                'x11-libs/libX11', 'x11-libs/libXcursor', 'x11-libs/libXi', 'x11-libs/libxcb',
                'x11-libs/libxkbcommon[X,wayland]', 'dev-libs/wayland')


def repository_files(version, commit, architecture, glibc_floor):
    digest(commit, git=True)
    if (not isinstance(version, str) or re.fullmatch(r'[0-9]+(?:\.[0-9]+)*', version) is None
            or len(version) > 100 or architecture not in {'x86_64', 'aarch64'}
            or not isinstance(glibc_floor, str) or re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', glibc_floor) is None
            or len(glibc_floor) > 100):
        raise ValueError('Gentoo metadata requires a fixed numeric version, native architecture and libc floor')
    payload = 'lurker-install-' + version + '-' + commit[:12] + '.tar.gz'
    keyword = {'x86_64': 'amd64', 'aarch64': 'arm64'}[architecture]
    requirements = ('>=sys-libs/glibc-' + glibc_floor, *DEPENDENCIES)
    ebuild = ('EAPI=8\n\nDESCRIPTION="Create and mount encrypted volumes and directories"\n'
              'SRC_URI="' + payload + '"\nS="${WORKDIR}/lurker-install"\nLICENSE="GPL-3"\n'
              'SLOT="0"\nKEYWORDS="~' + keyword + '"\nRESTRICT="fetch mirror strip"\nRDEPEND="\n'
              + ''.join('    ' + atom + '\n' for atom in requirements)
              + '"\n\nsrc_install() {\n    cp -a usr "${ED}" || die "copying verified Lurker payload failed"\n}\n'
              '\npkg_postinst() {\n    install -d -m 1777 "${EROOT}"/run/lurker-{run,session} || die\n}\n')
    return {**REPOSITORY, 'repository/app-crypt/lurker/lurker-' + version + '.ebuild': ebuild.encode()}, payload


def inspect_metadata(controls, version, commit, architecture, glibc_floor, payload_bytes, checksums):
    expected, payload = repository_files(version, commit, architecture, glibc_floor)
    if (not isinstance(controls, dict) or type(payload_bytes) is not int or not 0 < payload_bytes <= 8 * 1024**3
            or not isinstance(checksums, dict) or set(checksums) != {'blake2b', 'sha512'}
            or any(not isinstance(value, str) or re.fullmatch(r'[0-9a-f]{128}', value) is None for value in checksums.values())):
        raise ValueError('Gentoo controls lack a bounded payload or its complete strong digest pair')
    manifest = ('DIST ' + payload + ' ' + str(payload_bytes) + ' BLAKE2B ' + checksums['blake2b']
                + ' SHA512 ' + checksums['sha512'] + '\n').encode()
    expected['repository/app-crypt/lurker/Manifest'] = manifest
    if controls != expected:
        raise ValueError('Gentoo repository or ebuild differs from the fixed independently verified recipe')
    return {'name': 'app-crypt/lurker', 'repository': 'lurker-local', 'version': version, 'architecture': architecture,
            'payload': payload, 'payload_bytes': payload_bytes, 'payload_checksums': checksums,
            'dependencies': ['>=sys-libs/glibc-' + glibc_floor, *DEPENDENCIES],
            'control_sha256': {name: hashlib.sha256(value).hexdigest() for name, value in sorted(controls.items())}}
