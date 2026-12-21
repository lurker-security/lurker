"""Match an installed login-user vault to its two private Linux FUSE mounts."""

from typing import NamedTuple

from lurker_lab.common.linux_process_birth import linux_process_stat
from lurker_lab.common.records import bounded_regular_file, load_json
from lurker_lab.suites.storage.mounted_identity import mount_unescape


IMAGE_BYTES = 512 * 1024**2
FUSE_FILESYSTEM_NAMES = {'ntfs': 'ntfs3', 'fat32': 'vfat'}


class Provider(NamedTuple):
    method: str
    session: str
    transport: str
    directory: str
    raw_bytes: int


PROVIDERS = {
    'luks1': Provider('luks1', 'luks1_v1', 'lurker-luks', 'raw', IMAGE_BYTES - 2 * 1024**2),
    'luks': Provider('luks2', 'luks2_v1', 'lurker-luks', 'raw', IMAGE_BYTES - 16 * 1024**2),
    'veracrypt': Provider('veracrypt', 'veracrypt4', 'veracrypt', 'raw/.veracrypt_aux_mnt1', IMAGE_BYTES - 256 * 1024),
}


def private_mount(mounts, path, mount_id, name, uid):
    rows = [row for row in mounts if mount_unescape(row['mountpoint']) == str(path)]
    if len(rows) != 1:
        raise ValueError('The vault requires one mount at each private path')
    row = rows[0]
    options = set(row['options'])
    flags = set(row['super_options'])
    if (type(mount_id) is not int or mount_id != row['id'] or row['root'] != '/'
            or row['filesystem'] != 'fuse.' + name or row['source'] != name
            or not {'rw', 'nosuid', 'nodev'} <= options or not {'rw', f'user_id={uid}'} <= flags
            or (options | flags) & {'ro', 'allow_root', 'allow_other'}):
        raise ValueError('The private FUSE mount has a different owner, provider, ID or access mode')


def worker_alive(worker):
    if (not isinstance(worker, dict) or set(worker) != {'pid', 'start_time'}
            or any(type(value) is not int or value <= 0 for value in worker.values())):
        raise ValueError('The session has no valid worker identity')
    try:
        process = linux_process_stat(worker['pid'])
    except (FileNotFoundError, ProcessLookupError):
        return False
    return process['start_ticks'] == worker['start_time'] and process['state'] not in {'Z', 'X', 'x'}


def login_session(vault, mounts):
    uid, provider = vault.identity.uid, vault.provider
    directories = list(vault.runtime.glob('volume-*'))
    if len(directories) != 1:
        raise ValueError('The case requires one private vault session')
    directory = directories[0]
    for path in (vault.runtime, directory):
        info = path.lstat()
        if info.st_uid != uid or info.st_mode != 0o40700:
            raise ValueError('The vault session is outside the private runtime')

    def record(name, limit):
        path = directory / name
        info = path.lstat()
        if info.st_uid != uid or info.st_mode != 0o100600 or info.st_nlink != 1:
            raise ValueError('The vault session requires a private record')
        return bounded_regular_file(path, limit)

    session = load_json(record('session.json', 65536))
    expected = {'version': 2, 'provider': provider.session, 'owner_uid': uid,
                'source': str(vault.source), 'source_device': vault.original['device'],
                'source_inode': vault.original['inode'], 'mountpoint': str(vault.target),
                'filesystem': FUSE_FILESYSTEM_NAMES.get(vault.filesystem_name, vault.filesystem_name),
                'readonly': False, 'created_mountpoint': False}
    if not isinstance(session, dict) or any(type(session.get(k)) is not type(v) or session[k] != v
                                            for k, v in expected.items()):
        raise ValueError('The vault session differs from the selected provider, file or filesystem')
    view, raw = session['filesystem_mount_id'], session['raw_mount_id']
    raw_path = directory / provider.directory
    private_mount(mounts, vault.target, view, 'lurker-fs', uid)
    private_mount(mounts, raw_path, raw, provider.transport, uid)
    workers = [session['process']]
    if provider.transport == 'lurker-luks':
        if record('crypto-mount', 32) != f'{raw}\n'.encode() or record('crypto-ready', 6) != b'ready\n':
            raise ValueError('The LUKS worker did not confirm its private mount')
        workers.append(session['crypto_process'])
    if (view == raw or any(not worker_alive(worker) for worker in workers)
            or len({worker['pid'] for worker in workers}) != len(workers)):
        raise ValueError('The two private mounts require the original workers')
    return {'provider': provider.session, 'mount_id': view, 'raw_mount_id': raw,
            'raw_directory': str(raw_path), 'workers': workers}
