"""Verify private payloads and native ownership around Mac storage refusals."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import stat

from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.directories.directory_duplicate import PATHS
from lurker_lab.suites.directories.directory_preferences import case_sessions
from lurker_lab.suites.file_crypto.file_objects import descriptor_snapshot
from .macos_image_case import held_image_mount, private_image_digest
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


DATA = b'Lurker storage refusal persistence check\n'
PROOF = 'refusal-proof.bin'


@contextmanager
def held_volume(lifecycle):
    volume = lifecycle.volume
    if lifecycle.backend in DIRECTORY_ENGINES:
        with MountGuard(lifecycle.mountpoint, volume, os.getuid(), lifecycle.probe) as guard:
            guard.check(writable=True)
            yield guard.descriptor, volume['root']['device']
            guard.check(writable=True)
    else:
        device = volume['device' if lifecycle.backend == 'veracrypt' else 'volume']
        with held_image_mount(lifecycle.mountpoint, device) as (root, filesystem):
            if os.fstatvfs(root).f_flag & os.ST_RDONLY:
                raise ValueError('the original Mac vault is read-only')
            yield root, filesystem


def payload_digest(lifecycle, label, *, write=False):
    with held_volume(lifecycle) as (root, device):
        flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        if write:
            fd = os.open(PROOF, flags | os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=root)
            with os.fdopen(fd, 'wb') as target:
                info = os.fstat(fd)
                if info.st_dev != device or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError('new payload is outside the verified test mount')
                target.write(DATA)
                target.flush()
                os.fsync(fd)
        fd = os.open(PROOF, flags | os.O_RDONLY, dir_fd=root)
        with os.fdopen(fd, 'rb') as target:
            info = os.fstat(fd)
            if info.st_dev != device or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError('payload is not a regular file on the verified test mount')
            content = target.read(len(DATA) + 1)
            if not os.path.samestat(info, os.stat(PROOF, dir_fd=root, follow_symlinks=False)):
                raise ValueError('payload inode changed during readback')
            observation = {'file': mount_root_metadata(info), 'sha256': hashlib.sha256(content).hexdigest()}
            lifecycle.case.add_evidence(label + '-payload', observation)
            return observation['sha256']


def ciphertext_digest(lifecycle):
    if lifecycle.backend not in DIRECTORY_ENGINES:
        return private_image_digest(lifecycle, 544 * 1024**2)
    root = open_mount_directory(str(lifecycle.source))
    try:
        info = os.fstat(root)
        if (info.st_dev, info.st_ino) != lifecycle.source_identity or info.st_uid != os.getuid():
            raise ValueError('Mac ciphertext directory identity changed')
        entries = {}
        def fail(error):
            raise error

        for parent, directories, files, current in os.fwalk('.', dir_fd=root, onerror=fail):
            if parent.count('/') > 16 or len(entries) + len(files) + len(directories) > 1024:
                raise ValueError('Mac ciphertext tree exceeds the private fixture bounds')
            for name in directories + files:
                record = os.stat(name, dir_fd=current, follow_symlinks=False)
                if record.st_dev != info.st_dev or record.st_uid != info.st_uid:
                    raise ValueError('Mac ciphertext tree contains a foreign object')
                if name in directories and stat.S_ISDIR(record.st_mode):
                    digest = 'directory'
                elif stat.S_ISREG(record.st_mode) and record.st_nlink == 1:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
                    try:
                        if not os.path.samestat(record, os.fstat(fd)):
                            raise ValueError('Mac ciphertext file changed before observation')
                        digest = descriptor_snapshot(fd)['sha256']
                    finally:
                        os.close(fd)
                else:
                    raise ValueError('Mac ciphertext tree contains an unexpected special file')
                entries[os.fsencode(parent + '/' + name)] = digest.encode()
        if not entries or not os.path.samestat(info, lifecycle.source.lstat()):
            raise ValueError('Mac ciphertext directory changed during observation')
        return hashlib.sha256(b''.join(k + b'\0' + v + b'\0' for k, v in sorted(entries.items()))).hexdigest()
    finally:
        os.close(root)


def refuse(lifecycle, label, argv, secret=None):
    case = lifecycle.case
    prompts = ['Passphrase: '] if secret is not None else []
    result = case.private_terminal_operation(label, argv, case.work, lifecycle.environment, lifecycle.inputs,
                                             prompts, [secret] if prompts else [], timeout_seconds=120)
    terminal_check(case, label + '-terminal-protocol', result)
    case.check(label + '-exit', result['exit'])
    case.check(label + '-diagnostic', any(result['diagnostics'].get(name) is True
                                          for name in case.recipe['parameters']['private_diagnostics'][label]))


def wrong_passphrase(lifecycle, passphrase):
    case = lifecycle.case
    point = Path(lifecycle.mountpoint)
    underlay = mount_root_metadata(point.lstat())
    before = ciphertext_digest(lifecycle)
    case.add_evidence('wrong-before', {'ciphertext': before, 'underlay': underlay})
    wrong = (b'Y' if passphrase.startswith(b'X') else b'X') + passphrase[1:]
    refuse(lifecycle, 'wrong', [lifecycle.binary, 'mount', '--method', lifecycle.backend,
                                str(lifecycle.source), lifecycle.mountpoint], wrong)
    case.check('wrong-native-resources-absent', lifecycle.closed_fixture('wrong-closed')
               and mount_root_metadata(point.lstat()) == underlay and not list(point.iterdir()))
    after = ciphertext_digest(lifecycle)
    case.add_evidence('wrong-after', {'ciphertext': after, 'underlay': mount_root_metadata(point.lstat())})
    case.check('wrong-source-unchanged', before == after)


def active_fixture(lifecycle, label):
    volume = lifecycle.observe(label + '-volume')
    if volume != lifecycle.volume:
        raise ValueError('original Mac mount changed during refusal')
    sessions = []
    if lifecycle.backend in DIRECTORY_ENGINES:
        sessions = case_sessions(lifecycle.source, lifecycle.mountpoint)
        if (len(sessions) != 1 or sessions[0]['source'] != str(lifecycle.source)
                or sessions[0]['mountpoint'] != lifecycle.mountpoint or sessions[0]['backend'] != lifecycle.backend
                or sessions[0]['source_identity'] != dict(zip(('device', 'inode'), lifecycle.source_identity, strict=True))
                or sessions[0]['mounted_directory'] != {key: volume['root'][key] for key in ('device', 'inode')}):
            raise ValueError('directory vault is missing its original native session')
    return lifecycle.resources(label), sessions


def duplicate_clear(lifecycle):
    point, underlay, alias = lifecycle.duplicate
    return (not os.path.ismount(point) and mount_root_metadata(point.lstat()) == underlay and not list(point.iterdir())
            and (lifecycle.backend not in DIRECTORY_ENGINES or not case_sessions(alias, point)))


def alias_matches(lifecycle, alias, original):
    source, record = lifecycle.source, lifecycle.source.lstat()
    if (not os.path.samestat(original, alias.lstat()) or original.st_uid != os.getuid()
            or (record.st_dev, record.st_ino) != lifecycle.source_identity or record.st_uid != os.getuid()):
        return False
    if lifecycle.backend in DIRECTORY_ENGINES:
        return stat.S_ISDIR(record.st_mode) and alias.is_symlink() and os.readlink(alias) == source.name
    return record.st_mode == 0o100600 and record.st_nlink == 2 and os.path.samestat(record, alias.lstat())


def duplicate_opens(lifecycle, passphrase):
    case, source = lifecycle.case, lifecycle.source
    directory = lifecycle.backend in DIRECTORY_ENGINES
    alias = source.with_name('alias' + source.suffix)
    point = Path(lifecycle.mountpoint).with_name('duplicate')
    point.mkdir(mode=0o700)
    underlay = mount_root_metadata(point.lstat())
    lifecycle.duplicate = point, underlay, alias
    before = active_fixture(lifecycle, 'duplicate-before')
    case.add_evidence('duplicate-mountpoint', underlay)
    case.check('duplicate-fixture-ready', underlay['mode'] == 0o40700 and underlay['uid'] == os.getuid()
               and not os.path.lexists(alias) and duplicate_clear(lifecycle))
    for label, path in zip(PATHS, (source, alias), strict=True):
        if path == alias:
            if directory:
                alias.symlink_to(source.name, target_is_directory=True)
            else:
                os.link(source, alias, follow_symlinks=False)
            original = alias.lstat()
            case.check('duplicate-alias-matches', alias_matches(lifecycle, alias, original))
        try:
            secret = passphrase if directory or (path == alias and lifecycle.backend == 'apfs') else None
            refuse(lifecycle, label, [lifecycle.binary, 'mount', '--method', lifecycle.backend, str(path), str(point)], secret)
        finally:
            if path == alias and not case.retained and duplicate_clear(lifecycle) and alias_matches(lifecycle, alias, original):
                alias.unlink()
        case.check(label + '-and-mount-unchanged', duplicate_clear(lifecycle) and not os.path.lexists(alias)
                   and active_fixture(lifecycle, label + '-after') == before)
        case.check(label + '-payload-unchanged', payload_digest(lifecycle, label) == hashlib.sha256(DATA).hexdigest())
    point.rmdir()
    lifecycle.duplicate = None
    case.check('duplicate-leaves-retired', not os.path.lexists(point) and not os.path.lexists(alias))


def busy_close(lifecycle):
    case = lifecycle.case
    before = active_fixture(lifecycle, 'busy-before')
    original = open_mount_directory(os.getcwd())
    try:
        with held_volume(lifecycle) as (root, device):
            os.fchdir(root)
            try:
                cwd = mount_root_metadata(os.stat('.'))
                held = (os.getcwd() == lifecycle.mountpoint and cwd['device'] == device
                        and cwd == mount_root_metadata(os.fstat(root)))
                case.add_evidence('busy-consumer', {'pid': os.getpid(), 'root': cwd, 'admitted': held})
                case.check('busy-consumer-admitted', held)
                refuse(lifecycle, 'busy', lifecycle.close_arguments())
                case.check('busy-source-and-mount-unchanged', active_fixture(lifecycle, 'busy-after') == before
                           and os.getcwd() == lifecycle.mountpoint and mount_root_metadata(os.stat('.')) == cwd
                           and mount_root_metadata(os.fstat(root)) == cwd)
                case.check('busy-payload-unchanged', payload_digest(lifecycle, 'busy') == hashlib.sha256(DATA).hexdigest())
            finally:
                os.fchdir(original)
        released = mount_root_metadata(os.stat('.')) == mount_root_metadata(os.fstat(original))
    finally:
        os.close(original)
    case.check('busy-consumer-released', released)
