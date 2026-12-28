"""Start and identify one foreground macFUSE driver for a private raw file."""

import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_ufs2_identity import decode_ufs2_superblock
from .macos_guardian_evidence import GUARDIAN_PREFIX, mount_record
from lurker_lab.common.recipes.pkg_inputs import administrator_file


DRIVERS = {'ext4': 'fuse-ext2-macfuse', 'exfat': 'fuse-exfat-macfuse', 'ufs2': 'fuse-ufs'}
MOUNT_TYPES = {'ext4': ('macfuse_ext2', 'macfuse'), 'exfat': ('macfuse',), 'ufs2': ('macfuse',)}
IMAGE_BYTES = 64 * 1024**2


def macos_ufs2_capabilities(value):
    return (isinstance(value, dict) and all(type(value.get(name)) is int and value[name] == 1
                                           for name in ('ufs2_write_protocol', 'ufs2_directory_protocol')))


def backing_file(path, filesystem):
    if filesystem not in DRIVERS:
        raise ValueError('unknown native plain backing filesystem')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size != IMAGE_BYTES
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError('plain backing image is not the expected private regular file')
        facts = {}
        if filesystem == 'ext4':
            magic = os.pread(descriptor, 2, 1024 + 56)
            if magic != b'\x53\xef':
                raise ValueError('plain backing image lacks the ext4 superblock signature')
        elif filesystem == 'ufs2':
            superblock = os.pread(descriptor, 2048, 65536)
            facts = decode_ufs2_superblock(superblock)
            magic = superblock[1372:1376]
        else:
            header = os.pread(descriptor, 512, 0)
            magic = header[3:11]
            if (magic != b'EXFAT   ' or len(header) != 512 or header[108] != 9
                    or int.from_bytes(header[72:80], 'little') * 512 != IMAGE_BYTES):
                raise ValueError('plain exFAT backing image lacks a matching native volume header')
        if not os.path.samestat(info, os.stat(path, follow_symlinks=False)):
            raise ValueError('plain backing image changed during the native header check')
        return {'device': info.st_dev, 'inode': info.st_ino, 'bytes': info.st_size, 'uid': info.st_uid,
                'mode': 0o600, 'signature': magic.hex(), 'filesystem': filesystem, **facts}
    finally:
        os.close(descriptor)


def backing_command(filesystem, driver, image, mount, uid, gid):
    if filesystem == 'ext4':
        return [driver, image, mount, '-o', 'rw+,debug,noapplexattr']
    if filesystem == 'exfat':
        return [driver, '-d', '-o', f'rw,uid={uid},gid={gid},umask=077,fmask=177,dmask=077', image, mount]
    if filesystem == 'ufs2':
        return [driver, '-f', '-o', 'rw,nodev,nosuid', image, mount]
    raise ValueError('unadmitted Mac backing filesystem')


def exact_transport(line, filesystem, *options):
    if not isinstance(line, str) or not line.endswith(')') or ' (' not in line:
        return False
    flags = [part.strip() for part in line.rsplit(' (', 1)[-1][:-1].split(',')]
    return bool(flags) and flags[0] == filesystem and all(option in flags for option in options) and 'read-only' not in flags


def backing_transport(line, filesystem):
    options = ('nodev', 'nosuid') if filesystem == 'ufs2' else ()
    return any(exact_transport(line, native, *options) for native in MOUNT_TYPES[filesystem])


def backing_driver(filesystem, expected):
    path = Path(expected['path'])
    name = DRIVERS[filesystem]
    if filesystem == 'exfat':
        if path.parts[-4:] != ('Lurker.app', 'Contents', 'Helpers', name):
            raise ValueError('Expected the installed Mac exFAT helper')
    elif path != GUARDIAN_PREFIX.parent / name:
        raise ValueError('Unexpected Mac backing driver')
    program, digest = administrator_file(path, expected['sha256'])
    if expected != {'path': program, 'sha256': digest} or not os.access(program, os.X_OK):
        raise ValueError('The Mac backing driver differs from the verified executable')
    return program, digest


def launch_backing(request):
    if (not isinstance(request, dict) or set(request) != {'filesystem', 'image', 'mount', 'journal', 'driver'}
            or os.uname().sysname != 'Darwin' or os.getuid() <= 0 or os.geteuid() != os.getuid()):
        raise ValueError('Mac backing driver requires its native login account and fixed request schema')
    filesystem = request['filesystem']
    image, mount, journal = (Path(request[key]) for key in ('image', 'mount', 'journal'))
    if (filesystem not in DRIVERS or image.parent != mount.parent or journal.parent != image.parent.parent
            or image != image.resolve(strict=True) or mount != mount.resolve(strict=True)
            or journal.parent != journal.parent.resolve(strict=True)):
        raise ValueError('plain backing paths do not belong to the original private case')
    original = backing_file(image, filesystem)
    mount_info = mount.lstat()
    if (not stat.S_ISDIR(mount_info.st_mode) or mount_info.st_uid != os.getuid()
            or stat.S_IMODE(mount_info.st_mode) != 0o700 or os.listdir(mount) or os.path.ismount(mount)):
        raise ValueError('plain backing destination is not an empty private directory')
    driver, digest = backing_driver(filesystem, request['driver'])
    argv = backing_command(filesystem, driver, str(image), str(mount), os.getuid(), os.getgid())
    journal.mkdir(mode=0o700)
    atomic_json(journal / 'intent.json', {'source': original, 'argv': argv, 'driver_sha256': digest})
    with (journal / 'driver.log').open('xb') as output:
        child = subprocess.Popen(argv, cwd=image.parent, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                 start_new_session=True)
    birth = {'pid': child.pid, 'signature': process_identity(child.pid, 'UTC'), 'signature_tz': 'UTC'}
    atomic_json(journal / 'child.json', birth)
    until = time.monotonic() + 25
    while birth['signature'] and time.monotonic() < until and child.poll() is None:
        table = subprocess.check_output(['/sbin/mount'], text=True, timeout=5)
        row = mount_record(table, str(mount))
        if backing_transport(row, filesystem) and mount.stat().st_dev != mount_info.st_dev:
            observed = {'ready': True, 'child': birth, 'mount': row, 'source': original,
                        'device': mount.stat().st_dev, 'driver': driver}
            atomic_json(journal / 'result.json', observed)
            return observed
        time.sleep(0.15)
    result = {'ready': False, 'child': birth, 'exit': child.poll()}
    atomic_json(journal / 'result.json', result)
    return result


def main():
    try:
        packet = sys.stdin.buffer.read(32769)
        if len(packet) > 32768:
            raise ValueError('Mac backing request exceeds its fixed input bound')
        record = launch_backing(load_json(packet))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        record = {'ready': False, 'problem': str(error)}
    sys.stdout.buffer.write(json_bytes(record))
    return 0 if record['ready'] else 1
