"""Own and observe a disposable Linux loop with a writable native filesystem."""

import inspect
import os
from pathlib import Path
import pwd
import re

from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.storage.encrypted_control import (encrypted_control_attach, encrypted_control_release_loop,
                                encrypted_control_source_check, encrypted_control_unreferenced)
from .linux_apfs_identity import linux_apfs_identity
from .linux_btrfs_identity import linux_btrfs_identity
from .linux_exfat_identity import linux_exfat_identity
from .linux_ext4_identity import linux_ext4_identity
from .linux_hammer2_identity import linux_hammer2_identity
from .linux_guard import guard_owner, root_directory, root_path, save_record
from .linux_loop_identity import observe_linux_loop, storage_source_record
from .linux_luks1_profile import read_luks1_profile
from .linux_luks2_profile import read_luks2_profile
from .linux_ntfs_identity import linux_ntfs_identity
from .linux_policy_device import policy_device_node, policy_loop_units, remove_new_policy_loop
from .linux_process_identity import linux_original_process_absence
from .linux_state import mount_inventory
from .linux_storage_identity import (
    administrator_storage_source, linux_mapper_identity, read_tcrypt_geometry, stable_linux_filesystem,
)
from .linux_ufs1_identity import check_ufs1_mount, decode_ufs1_superblock, linux_ufs1_identity
from .linux_ufs2_identity import observe_linux_ufs2
from .linux_xfs_identity import linux_xfs_identity
from .linux_zfs_identity import linux_zfs_identity
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import linux_mount_identity, mount_unescape


UFS_DEVICE_BASE = '/srv/build/lurker/protected/lab/ufs1-devices'
UFS_DEVICE_BYTES = 536870912
BTRFS_DEVICE_BASE = '/srv/build/lurker/protected/lab/btrfs-devices'
DEVICE_BASES = {'ufs1': UFS_DEVICE_BASE, 'ufs2': '/srv/build/lurker/protected/lab/ufs2-devices', 'btrfs': BTRFS_DEVICE_BASE,
                'ext4': '/srv/build/lurker/protected/lab/ext4-devices', 'xfs': '/srv/build/lurker/protected/lab/xfs-devices',
                'exfat': '/srv/build/lurker/protected/lab/exfat-devices', 'ntfs': '/srv/build/lurker/protected/lab/ntfs-devices',
                'hammer2': '/srv/build/lurker/protected/lab/hammer2-devices', 'zfs': '/srv/build/lurker/protected/lab/zfs-devices',
                'apfs': '/srv/build/lurker/protected/lab/apfs-devices'}
DEVICE_SUPERBLOCKS = {'ext4': linux_ext4_identity, 'xfs': linux_xfs_identity,
                      'exfat': linux_exfat_identity, 'ntfs': linux_ntfs_identity, 'hammer2': linux_hammer2_identity,
                      'zfs': linux_zfs_identity, 'apfs': linux_apfs_identity}


def ufs_device_loop(claim):
    loop = observe_linux_loop({'schema': 1, 'lock': claim['lock'], 'image': claim['image'],
                              'expected_image': claim['source'], 'loop': claim['loop']['loop']},
                             live_payload=True)
    if loop != claim['loop'] or policy_device_node(loop['loop']) != claim['node']:
        raise ValueError('The device does not match its original owned loop')
    return loop


def ufs_device_profile(claim, *, luks_format='luks2'):
    import hashlib

    image = claim['image']
    descriptor = os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if storage_source_record(os.fstat(descriptor)) != claim['source']:
            raise ValueError('The device changed its original source before metadata verification')
        if luks_format == 'luks1':
            return read_luks1_profile(descriptor, cipher='aes')
        if luks_format == 'tcrypt':
            geometry = read_tcrypt_geometry(descriptor)
            headers = [os.pread(descriptor, 512, offset) for offset in (0, claim['source']['bytes'] - 128 * 1024)]
            if any(len(header) != 512 or not any(header) for header in headers) or headers[0] == headers[1]:
                raise ValueError('The owned device lacks distinct populated VeraCrypt header regions')
            if storage_source_record(os.fstat(descriptor)) != claim['source']:
                raise ValueError('The original owned device image changed during header verification')
            return geometry | {'header_sha256': [hashlib.sha256(header).hexdigest() for header in headers]}
        return read_luks2_profile(descriptor)
    finally:
        os.close(descriptor)


def ufs_device_observation(claim, mounted, *, filesystem='ufs1', luks_format='luks2', ufs2_driver_sha256=None):
    loop = ufs_device_loop(claim)
    rows = mount_inventory(Path('/proc/self/mountinfo').read_text())
    matches = [row for row in rows if mount_unescape(row['mountpoint']) == claim['mountpoint']]
    loop_sysfs = Path('/sys/class/block', Path(loop['loop']).name)
    holders = sorted((loop_sysfs/'holders').iterdir())
    if mounted:
        if len(holders) != 1 or len(matches) != 1:
            raise ValueError('Device fixture requires one dependent mapper and one exact mount')
        mapper = linux_mapper_identity('/dev/' + holders[0].name, luks_format=luks_format)
        descriptor = open_mount_directory(claim['mountpoint'])
        try:
            mount = linux_mount_identity(claim['mountpoint'], descriptor)
            if filesystem == 'ufs1':
                identity = linux_ufs1_identity(mount, mapper)
            elif filesystem == 'ufs2':
                identity = stable_linux_filesystem('ufs2', observe_linux_ufs2(mount, mapper, ufs2_driver_sha256))
            elif filesystem == 'btrfs':
                if mount['filesystem'] != 'btrfs' or mount['readonly'] is not False:
                    raise ValueError('The Btrfs device fixture is not mounted writable')
                identity = linux_btrfs_identity(descriptor)
                if (identity['device_bytes'] != mapper['bytes']
                        or linux_mapper_identity(identity['device_path'], luks_format=luks_format) != mapper):
                    raise ValueError('The Btrfs root does not belong to the original mapper')
            else:
                identity = DEVICE_SUPERBLOCKS[filesystem](mount, mapper)
        finally:
            os.close(descriptor)
        profile = ufs_device_profile(claim, luks_format=luks_format)
        mapper_prefix = 'CRYPT-' + luks_format.upper() + '-'
        if luks_format != 'tcrypt':
            mapper_prefix += profile['uuid'].replace('-', '') + '-'
        if (mapper['loop'] != loop['loop'] or mapper['bytes'] != profile['payload_bytes']
                or filesystem == 'ufs1' and luks_format != 'tcrypt' and profile['sector_bytes'] != 512
                or mapper['uuid'] != mapper_prefix + mapper['name']
                or mount['root']['uid'] != claim['lock']['uid'] or mount['root']['gid'] != claim['gid']
                or mount['root']['mode'] != 0o40700):
            raise ValueError('Mounted device does not match its encrypted profile and private caller root')
        if ufs_device_loop(claim) != loop:
            raise ValueError('The device loop changed during mount verification')
        if filesystem == 'btrfs':
            identity = {name: value for name, value in identity.items() if name != 'bytes_used'}
        return {'loop': loop, 'profile': profile, 'mapper': mapper, 'mount': mount, filesystem: identity}
    loop_number = '7:' + str(loop['number'])
    if holders or matches or any(row['device'] == loop_number for row in rows):
        raise ValueError('The device or its owned mountpoint is still in use')
    descriptor = open_mount_directory(claim['mountpoint'])
    try:
        if mount_root_metadata(os.fstat(descriptor)) != claim['leaf'] or os.listdir(descriptor):
            raise ValueError('The device mountpoint no longer has its original empty directory')
    finally:
        os.close(descriptor)
    return {'loop': loop}


def ufs_device_operation(request, *, filesystem='ufs1', luks_format='luks2', ufs2_driver_sha256=None):
    import fcntl

    actions = {'prepare', 'closed', 'profile', 'mounted', 'retire'}
    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[0-9a-f]{32}', request['transaction']) is None
            or request['action'] not in actions):
        raise ValueError('Device fixture request does not match its fixed operation')
    owner = guard_owner(request['lock'])
    if (filesystem not in DEVICE_BASES or owner['host_id'] not in LINUX or luks_format not in {'luks1', 'luks2', 'tcrypt'}
            or not valid_device_driver(filesystem, ufs2_driver_sha256)):
        raise ValueError('Device fixture requires its assigned native Linux host and filesystem')
    uses_ufs2 = filesystem == 'ufs2'
    transaction, action = request['transaction'], request['action']
    base = DEVICE_BASES[filesystem]
    prefix = Path(base)/transaction
    if action == 'prepare':
        root_directory(base, 0o755)
        # The login-user observer opens each component as a directory. The
        # journal and mounted payload have their own mode 0700 boundaries.
        prefix.mkdir(mode=0o755)
        prefix.chmod(0o755)
    root_path(prefix, True)
    journal = root_directory(prefix/'journal')
    descriptor = os.open(journal/'guard', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        root_path(journal/'guard')
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim_path, state_path = journal/'claim.json', journal/'state.json'
        if action == 'prepare':
            save_record(journal/'intent.json', request)
            image = journal/'image'
            user = pwd.getpwuid(owner['uid'])
            mountpoint = prefix/'mnt'
            mountpoint.mkdir(mode=0o700)
            os.chown(mountpoint, user.pw_uid, user.pw_gid)
            image_fd = os.open(image, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.ftruncate(image_fd, UFS_DEVICE_BYTES)
                os.fchown(image_fd, user.pw_uid, user.pw_gid)
                os.fsync(image_fd)
                source = storage_source_record(os.fstat(image_fd))
            finally:
                os.close(image_fd)
            claim = {'schema': 1, 'lock': owner, 'transaction': transaction, 'image': str(image), 'source': source,
                     'mountpoint': str(mountpoint), 'leaf': mount_root_metadata(mountpoint.lstat()), 'gid': user.pw_gid}
            if filesystem != 'ufs1':
                claim['filesystem'] = filesystem
            if luks_format != 'luks2':
                claim['luks_format'] = luks_format
            if uses_ufs2:
                claim['ufs2_driver_sha256'] = ufs2_driver_sha256
            save_record(state_path, {'status': 'preparing'})
            units = policy_loop_units()
            path = encrypted_control_attach(claim, journal)
            loop = observe_linux_loop({'schema': 1, 'lock': owner, 'image': str(image),
                                        'expected_image': source, 'loop': path})
            if loop['readonly'] or loop['autoclear']:
                raise ValueError('The device needs its original whole writable loop')
            claim.update(loop=loop, node=policy_device_node(path), new_unit=loop['number'] not in units)
            save_record(claim_path, claim)
            observed = ufs_device_observation(claim, False, filesystem=filesystem, luks_format=luks_format)
            save_record(state_path, {'status': 'ready'})
        else:
            state = load_json(root_path(state_path).read_bytes())
            claim = load_json(root_path(claim_path).read_bytes())
            if (state.get('status') != 'ready' or set(state) - {'status', 'ufs2_process'}
                    or 'ufs2_process' in state and not uses_ufs2
                    or claim['lock'] != owner or claim['transaction'] != transaction
                    or claim.get('filesystem', 'ufs1') != filesystem
                    or claim.get('luks_format', 'luks2') != luks_format
                    or claim.get('ufs2_driver_sha256') != ufs2_driver_sha256
                    or claim['image'] != str(journal/'image') or claim['mountpoint'] != str(prefix/'mnt')):
                raise ValueError('The device changed its protected original claim')
            observed = ufs_device_observation(claim, action == 'mounted', filesystem=filesystem, luks_format=luks_format,
                                              ufs2_driver_sha256=ufs2_driver_sha256)
            if uses_ufs2 and action == 'mounted':
                current = observed['ufs2']['driver']['process']
                if state.get('ufs2_process', current) != current:
                    raise ValueError('The original UFS2 driver changed before the ordinary close')
                save_record(state_path, {'status': 'ready', 'ufs2_process': current})
            elif 'ufs2_process' in state:
                if not linux_original_process_absence(state['ufs2_process'])['original_absent']:
                    raise ValueError('The original UFS2 driver remains after the ordinary close')
                save_record(state_path, {'status': 'ready'})
            if action == 'profile':
                observed['profile'] = ufs_device_profile(claim, luks_format=luks_format)
            if action == 'retire':
                save_record(state_path, {'status': 'retiring'})
                encrypted_control_release_loop(claim, claim['loop']['loop'])
                observed['release'] = encrypted_control_unreferenced(claim)
                remove_new_policy_loop(claim)
                os.unlink(claim['image'])
                os.rmdir(claim['mountpoint'])
                save_record(state_path, {'status': 'retired'})
        guard_owner(owner)
        # The shared evidence contains the device identity without the lock credential.
        claim = {key: value for key, value in claim.items() if key != 'lock'}
        return {'schema': 1, 'action': action, 'claim': claim, 'observation': observed}
    finally:
        os.close(descriptor)


def valid_device_driver(filesystem, digest):
    if filesystem == 'ufs2':
        return isinstance(digest, str) and re.fullmatch('[a-f0-9]{64}', digest) is not None
    return digest is None


def administrator_ufs_device_source(*, filesystem='ufs1', luks_format='luks2', ufs2_driver_sha256=None):
    if (filesystem not in DEVICE_BASES or luks_format not in {'luks1', 'luks2', 'tcrypt'}
            or not valid_device_driver(filesystem, ufs2_driver_sha256)):
        raise ValueError('Unknown owned device fixture filesystem')
    observer = DEVICE_SUPERBLOCKS.get(filesystem)
    uses_ufs2 = filesystem == 'ufs2'
    native_filesystem = filesystem if observer or uses_ufs2 else None
    source = administrator_storage_source(native_filesystem=native_filesystem, luks_format=luks_format,
                                          allow_ufs=uses_ufs2).rsplit('\ntry:\n raw=', 1)[0]
    source += '\nimport os,pwd,re\nfrom pathlib import Path\n'
    source += f'\nUFS_DEVICE_BYTES={UFS_DEVICE_BYTES!r}\nDEVICE_BASES={DEVICE_BASES!r}\nLINUX={tuple(sorted(LINUX))!r}\n'
    filesystem_helpers = (linux_original_process_absence,) if uses_ufs2 else (
        check_ufs1_mount, decode_ufs1_superblock, linux_ufs1_identity,
    ) if filesystem == 'ufs1' else ()
    source += f'DEVICE_SUPERBLOCKS={{{filesystem!r}:{observer.__name__}}}\n' if observer else 'DEVICE_SUPERBLOCKS={}\n'
    source += '\n'.join(inspect.getsource(function) for function in (
        root_directory, save_record, encrypted_control_source_check, encrypted_control_attach,
        encrypted_control_release_loop, encrypted_control_unreferenced, policy_device_node, policy_loop_units,
        remove_new_policy_loop, *filesystem_helpers, valid_device_driver, ufs_device_loop,
        ufs_device_profile, ufs_device_observation, ufs_device_operation))
    source += f'''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('Device fixture request exceeds its byte limit')
 observed=ufs_device_operation(load_json(raw), filesystem={filesystem!r}, luks_format={luks_format!r},
                                 ufs2_driver_sha256={ufs2_driver_sha256!r})
 print(json.dumps(observed,sort_keys=True,allow_nan=False))
except Exception as error:
 print(json.dumps({{'schema':1,'state':'refused','error':str(error)}}))
 raise SystemExit(1)
'''
    if len(source.encode()) >= 128 * 1024:
        raise ValueError('The device fixture program exceeds its byte limit')
    return source
