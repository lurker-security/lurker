"""Validate native RPM headers against frozen Linux payload expectations."""

from pathlib import PurePosixPath
import re
import stat

from lurker_build.common.records import load_json
from .linux_payload import validate_files
from lurker_build.common.validation import evidence_path


IDENTITY = ('NAME', 'VERSION', 'RELEASE', 'ARCH', 'EPOCHNUM', 'OS', 'LICENSE', 'PAYLOADFORMAT', 'FILEDIGESTALGO')
HOOKS = ('PREIN', 'POSTIN', 'PREUN', 'POSTUN', 'PRETRANS', 'POSTTRANS', 'PREUNTRANS', 'POSTUNTRANS',
         'VERIFYSCRIPT', 'TRIGGERSCRIPTS', 'FILETRIGGERSCRIPTS', 'TRANSFILETRIGGERSCRIPTS')
FILE_TAGS = ('FILENAMES', 'FILEMODES', 'FILEUSERNAME', 'FILEGROUPNAME', 'FILEFLAGS', 'FILECAPS', 'FILECONTEXTS', 'FILEDIGESTS', 'FILELINKTOS')
HEADER_QUERY = ''.join('%{' + tag + ':json}\\n' for tag in IDENTITY)
HEADER_QUERY += ''.join('%|' + tag + '?{true}:{false}|\\n' for tag in HOOKS)
HEADER_QUERY += '[' + '\\t'.join('%{' + tag + ':json}' for tag in FILE_TAGS) + '\\n]'
REQUIRES_QUERY = '[%{REQUIRENAME:json}\\t%{REQUIREVERSION:json}\\t%{REQUIREFLAGS:json}\\n]'
COMMON = {'cryptsetup', 'util-linux', 'fuse', 'fuse3', 'fontconfig', 'sudo',
          'e2fsprogs', 'xfsprogs', 'ntfs-3g', 'ntfsprogs', 'exfatprogs', 'dosfstools'}
DEPENDENCIES = {
    'fedora': COMMON | {'libargon2', 'device-mapper-libs', 'libgcrypt', 'json-c', 'libuuid',
                        'btrfs-progs', 'fuse-libs', 'fuse3-libs', 'libgcc', 'libgomp', 'libstdc++', 'dejavu-sans-fonts',
                        'libX11', 'libX11-xcb', 'libXcursor', 'libXi', 'libxcb', 'libxkbcommon', 'libxkbcommon-x11', 'libwayland-client'},
    'opensuse-leap': COMMON | {'libargon2-1', 'libdevmapper1_03', 'libgcrypt20', 'libjson-c5', 'libuuid1',
                        'btrfsprogs', 'libfuse2', 'libgcc_s1', 'libgomp1', 'libstdc++6', 'dejavu-fonts', 'libX11-6',
                              'libX11-xcb1', 'libXcursor1', 'libXi6', 'libxcb1', 'libxkbcommon0', 'libxkbcommon-x11-0', 'libwayland-client0', 'libfuse3-3'},
}
RPMLIB = {'rpmlib(CompressedFileNames)': '3.0.4-1', 'rpmlib(FileDigests)': '4.6.0-1',
          'rpmlib(PayloadFilesHavePrefix)': '4.0-1', 'rpmlib(PayloadIsZstd)': '5.4.18-1',
          'rpmlib(PayloadIsXz)': '5.2-1'}


def scalar(value):
    # RPM emits the unquoted token (none) for a missing tag even with :json.
    return None if value == '(none)' else load_json(value.encode('utf-8'))


def header_inventory(content, files, version, architecture):
    validate_files(files)
    if not isinstance(content, str) or len(content.encode()) > 64 * 1024**2:
        raise ValueError('native RPM header exceeds its observation limit')
    lines = content.splitlines()
    if len(lines) <= len(IDENTITY) + len(HOOKS):
        raise ValueError('native RPM header omits its identity or file inventory')
    identity = dict(zip(IDENTITY, (scalar(line) for line in lines[:len(IDENTITY)])))
    expected = dict(zip(IDENTITY, ('lurker', version, '1', architecture, 0, 'linux', 'GPL-3.0-only', 'cpio', 8)))
    if identity != expected or type(identity['EPOCHNUM']) is not int or type(identity['FILEDIGESTALGO']) is not int:
        raise ValueError('native RPM header differs from the fixed identity or digest algorithm')
    hooks = [scalar(line) for line in lines[len(IDENTITY):len(IDENTITY) + len(HOOKS)]]
    if any(value is not False for value in hooks):
        raise ValueError('native RPM contains a scriptlet, verification hook or trigger')
    expected_directories = {str(parent) for name in files for parent in PurePosixPath(name).parents if str(parent) != '.'}
    inventory, directories = {}, []
    for line in lines[len(IDENTITY) + len(HOOKS):]:
        values = line.split('\t')
        if len(values) != len(FILE_TAGS):
            raise ValueError('native RPM file header has an ambiguous field count')
        name, mode, user, group, flags, caps, context, digest, target = map(scalar, values)
        if not isinstance(name, str) or not name.startswith('/'):
            raise ValueError('native RPM file header lacks an absolute installation path')
        name = evidence_path(name[1:])
        if name in inventory or name in directories or len(inventory) + len(directories) >= 250000:
            raise ValueError('native RPM file header repeats a path or exceeds its limit')
        if (type(mode) is not int or type(flags) is not int or flags != 0 or user != 'root' or group != 'root'
                or caps not in {None, ''} or context not in {None, ''}):
            raise ValueError('native RPM file header has unsafe owners, flags or security attributes')
        if stat.S_ISDIR(mode):
            if mode != stat.S_IFDIR | 0o755 or name not in expected_directories or digest not in {None, ''} or target not in {None, ''}:
                raise ValueError('native RPM directory has unrelated scope or unsafe metadata')
            directories.append(name)
        elif stat.S_ISLNK(mode):
            if mode != stat.S_IFLNK | 0o777 or not isinstance(target, str) or not target or digest not in {None, ''}:
                raise ValueError('native RPM symbolic link has unsafe metadata')
            inventory[name] = {'symlink': target}
        elif stat.S_ISREG(mode):
            if mode not in {stat.S_IFREG | 0o644, stat.S_IFREG | 0o755} or target not in {None, ''} or not isinstance(digest, str) or re.fullmatch('[a-f0-9]{64}', digest) is None:
                raise ValueError('native RPM regular file has unsafe metadata or no SHA-256 digest')
            inventory[name] = {'sha256': digest, 'executable': bool(mode & 0o111)}
        else:
            raise ValueError('native RPM file header contains a special file')
    if inventory != files:
        raise ValueError('native RPM file header differs from the verified stage and integration assets')
    return {'identity': identity, 'files': inventory, 'directories': sorted(directories), 'hooks_absent': True}


def dependency_inventory(content, distribution, glibc_floor):
    if distribution not in DEPENDENCIES or not isinstance(glibc_floor, str) or re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', glibc_floor) is None:
        raise ValueError('native RPM dependencies require their fixed distribution and compiled libc floor')
    if not isinstance(content, str) or len(content.encode()) > 1024**2:
        raise ValueError('native RPM dependency table exceeds its observation limit')
    result = {}
    for line in content.splitlines():
        values = line.split('\t')
        if len(values) != 3:
            raise ValueError('native RPM dependency row has an ambiguous field count')
        name, version, flags = map(scalar, values)
        if not isinstance(name, str) or name in result or type(flags) is not int:
            raise ValueError('native RPM dependency identity is invalid or duplicated')
        expected = (glibc_floor, 12) if name == 'glibc' else (RPMLIB[name], 16777226) if name in RPMLIB else ('', 0) if name in DEPENDENCIES[distribution] else None
        if expected is None or (version, flags) != expected:
            raise ValueError('native RPM dependency differs from the fixed runtime requirements')
        result[name] = {'version': version, 'flags': flags}
    if not DEPENDENCIES[distribution] | {'glibc'} <= result.keys():
        raise ValueError('native RPM omits a required runtime dependency')
    return result
