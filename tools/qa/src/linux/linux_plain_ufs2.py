"""Prepare, verify, and release a private UFS2 directory backing on Linux."""

import hashlib
import inspect
import os
from pathlib import Path
import pwd
import re
import stat

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.storage.encrypted_control import encrypted_control_unreferenced
from .linux_guard import guard_owner, root_directory, root_path, save_record
from .linux_loop_identity import storage_source_record
from .linux_plain_btrfs import IMAGE_BYTES, plain_login_directory, plain_mount_row, plain_tool
from .linux_process_identity import linux_process_stat
from .linux_state import mount_inventory
from .linux_ufs2_identity import UFS2_OBSERVERS, decode_ufs2_superblock, linux_ufs2_attached_driver
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import linux_mount_identity, mount_unescape
from lurker_lab.suites.storage.storage_native_command import storage_native_command


PLAIN_UFS2 = '/srv/build/lurker/protected/lab/plain-ufs2'
DRIVER = '/usr/local/bin/fuse-ufs'
MOUNT_RESTRICTIONS = ',nosuid,nodev,noexec'


def plain_ufs2_observation(claim, row, driver_sha256):
    image, target = claim['image'], claim['mountpoint']
    if (row['filesystem'] not in {'fuse', 'fuse.ufs'} or row['root'] != '/'
            or not {'rw', 'nodev', 'nosuid', 'noexec'} <= set(row['options'])
            or mount_unescape(row['source']) not in {image, 'fusefs'}):
        raise ValueError('Plain UFS2 backing differs from the assigned private writable mount')
    descriptor = open_mount_directory(target)
    try:
        mount = linux_mount_identity(target, descriptor)
        if mount['mount_id'] != str(row['id']) or mount['readonly'] or mount['root']['uid'] != 0:
            raise ValueError('Held UFS2 directory differs from its protected mount')
        source = os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if storage_source_record(os.fstat(source)) != claim['source']:
                raise ValueError('Plain UFS2 image differs from the original inode')
            geometry = decode_ufs2_superblock(os.pread(source, 2048, 65536))
            driver = linux_ufs2_attached_driver(mount, (image,), claim['source'] | {'kind': 'regular'},
                                               driver_sha256, MOUNT_RESTRICTIONS)
            if (storage_source_record(os.fstat(source)) != claim['source']
                    or storage_source_record(os.lstat(image)) != claim['source']
                    or decode_ufs2_superblock(os.pread(source, 2048, 65536)) != geometry
                    or linux_mount_identity(target, descriptor) != mount):
                raise ValueError('Plain UFS2 mount or image changed during observation')
        finally:
            os.close(source)
    finally:
        os.close(descriptor)
    driver['process'].pop('state', None)
    return {'mount': mount, 'filesystem': geometry, 'driver': driver}


def plain_ufs2_operation(request, formatter, driver_sha256):
    import fcntl

    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'action', 'transaction'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in ('prepare', 'observe', 'retire')
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None):
        raise ValueError('Plain UFS2 backing requires its fixed machine lock and transaction')
    owner = guard_owner(request['lock'])
    transaction, action = request['transaction'], request['action']
    base = Path(PLAIN_UFS2)
    prefix = base / transaction
    if action == 'prepare':
        capacity = os.statvfs(base.parent)
        available = capacity.f_bavail * capacity.f_frsize
        if available < IMAGE_BYTES:
            return {'schema': 1, 'transaction': transaction, 'status': 'blocked', 'path': str(base.parent),
                    'required_bytes': IMAGE_BYTES, 'available_bytes': available}
        formatter_path = Path(formatter['path'])
        command = root_path(formatter_path.resolve(strict=True), single=False)
        with command.open('rb') as stream:
            if formatter_path.name != 'makefs-freebsd' or hashlib.file_digest(stream, 'sha256').hexdigest() != formatter['sha256']:
                raise ValueError('Plain UFS2 formatter differs from its admitted executable')
        driver = root_path(Path(DRIVER).resolve(strict=True))
        with driver.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != driver_sha256:
                raise ValueError('Plain UFS2 driver differs from its protected preflight digest')
        root_directory(base, 0o755)
        prefix.mkdir(mode=0o700)
    elif action == 'retire' and not os.path.lexists(prefix):
        return {'schema': 1, 'transaction': transaction, 'status': 'retired', 'release': {'no_fixture': True}}
    root_path(prefix, True)
    journal = root_directory(prefix / 'journal')
    guard = os.open(journal / 'guard', os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root_path(journal / 'guard')
        image, target = journal / 'backing.img', prefix / 'backing'
        original, opened, retired = (journal / name for name in ('claim.json', 'mounted.json', 'retired.json'))
        if action == 'prepare':
            target.mkdir(mode=0o700)
            seed = journal / 'seed'
            seed.mkdir(mode=0o700)
            storage_native_command(journal, 'format-ufs2', [str(command), '-t', 'ffs', '-B', 'little',
                                   '-o', 'version=2,bsize=32768,fsize=4096', '-s', str(IMAGE_BYTES), str(image), str(seed)],
                                   allow_executable_hardlinks=True)
            seed.rmdir()
            source = storage_source_record(root_path(image).lstat())
            if source['bytes'] != IMAGE_BYTES or source['mode'] != stat.S_IFREG | 0o600:
                raise ValueError('Plain UFS2 formatter did not create the assigned private image')
            claim = {'lock': owner, 'transaction': transaction, 'image': str(image), 'source': source,
                     'mountpoint': str(target), 'underlay': mount_root_metadata(target.lstat()),
                     'gid': pwd.getpwuid(owner['uid']).pw_gid}
            save_record(original, claim)
            options = f'rw,allow_other,fsname={image}{MOUNT_RESTRICTIONS}'
            storage_native_command(journal, 'mount-ufs2', [str(driver), '-o', options, str(image), str(target)])
            target.chmod(0o711)
        else:
            claim = load_json(root_path(original).read_bytes())
            if (claim['lock'] != owner or claim['transaction'] != transaction
                    or claim['image'] != str(image) or claim['mountpoint'] != str(target)):
                raise ValueError('Plain UFS2 source differs from its original transaction')
            if action == 'retire' and retired.exists():
                receipt = load_json(root_path(retired).read_bytes())
                if os.path.lexists(image) or os.path.lexists(target) or receipt['transaction'] != transaction:
                    raise ValueError('Retired UFS2 backing reappeared')
                guard_owner(owner)
                return receipt
        if storage_source_record(root_path(image).lstat()) != claim['source']:
            raise ValueError('Plain UFS2 image differs from the original private inode')
        row = plain_mount_row(str(target))
        if action == 'retire':
            admitted = load_json(root_path(opened).read_bytes())['backing'] if opened.exists() else None
            if row is not None:
                observed = plain_ufs2_observation(claim, row, driver_sha256)
                if admitted is not None and observed != admitted:
                    raise ValueError('Plain UFS2 backing changed before ordinary unmount')
                admitted = observed
                storage_native_command(journal, 'unmount-ufs2', [plain_tool('umount'), str(target)])
            if (plain_mount_row(str(target)) is not None or mount_root_metadata(target.lstat()) != claim['underlay']
                    or any(target.iterdir())):
                raise ValueError('Plain UFS2 backing left a mount or changed its original empty underlay')
            if admitted is not None:
                original_driver = admitted['driver']['process']
                try:
                    live = linux_process_stat(original_driver['pid'])
                except (FileNotFoundError, ProcessLookupError):
                    live = None
                if live and live['start_ticks'] == original_driver['start_ticks'] and live['state'] not in {'Z', 'X', 'x'}:
                    raise ValueError('Plain UFS2 driver still owns its original process')
            release = encrypted_control_unreferenced(claim)
            image.unlink()
            target.rmdir()
            receipt = {'schema': 1, 'transaction': transaction, 'status': 'retired', 'release': release}
            save_record(retired, receipt)
        else:
            if row is None:
                raise ValueError('Plain UFS2 backing has no native mount')
            backing = plain_ufs2_observation(claim, row, driver_sha256)
            if action == 'prepare':
                directory = target / 'data'
                directory.mkdir(mode=0o700)
                os.chown(directory, owner['uid'], claim['gid'])
            receipt = {'schema': 1, 'transaction': transaction, 'status': 'ready',
                       'backing': backing, 'directory': plain_login_directory(claim, backing)}
            if action == 'prepare':
                save_record(opened, receipt)
                prefix.chmod(0o711)
            elif receipt != load_json(root_path(opened).read_bytes()):
                raise ValueError('Plain UFS2 backing differs from its original mounted identity')
        guard_owner(owner)
        return receipt
    finally:
        os.close(guard)


def administrator_plain_ufs2_source(formatter, driver_sha256):
    source = 'import hashlib,json,os,pwd,re,shutil,stat,sys\nfrom pathlib import Path\n_storage_children=[]\n'
    source += f'PLAIN_UFS2={PLAIN_UFS2!r}\nDRIVER={DRIVER!r}\nIMAGE_BYTES={IMAGE_BYTES}\nMOUNT_RESTRICTIONS={MOUNT_RESTRICTIONS!r}\n'
    functions = (unique_object, reject_constant, load_json, root_path, root_directory, save_record, guard_owner,
                 open_mount_directory, mount_root_metadata, storage_source_record, mount_inventory, mount_unescape,
                 linux_mount_identity, storage_native_command, encrypted_control_unreferenced, plain_login_directory,
                 plain_mount_row, plain_tool, *UFS2_OBSERVERS, plain_ufs2_observation, plain_ufs2_operation)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += f'''
try:
 os.umask(0o077)
 data=sys.stdin.buffer.read(16385)
 if len(data)>16384:raise ValueError('Plain UFS2 request exceeds its size bound')
 print(json.dumps(plain_ufs2_operation(load_json(data), {formatter!r}, {driver_sha256!r}),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({{'schema':1,'status':'refused','problem':str(error)}},sort_keys=True,allow_nan=False),flush=True)
 raise SystemExit(1)
'''
    if len(source.encode()) >= 128 * 1024:
        raise ValueError('Plain UFS2 backing administrator program exceeds its byte limit')
    return source
