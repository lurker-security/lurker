"""Shared native observations for the executor, CLI cases and recovery."""

from dataclasses import dataclass
import os
from pathlib import Path
import platform
import stat
import xml.etree.ElementTree as ET

from lurker_lab.common.records import bounded_regular_file, load_json
from lurker_lab.common.transport.jobs import birth_signature
from .mounted_identity import mount_unescape

from lurker_lab.suites.dragonfly import dragonfly_smoke
from lurker_lab.suites.freebsd import freebsd_smoke
from lurker_lab.suites.macos import macos_smoke
from lurker_lab.suites.netbsd import netbsd_smoke
from lurker_lab.suites.openbsd import openbsd_smoke
from lurker_lab.suites.openbsd.openbsd_storage import reboot_inventory_matches as openbsd_inventory_matches
from lurker_lab.suites.interfaces.helper_recipe import helper_system
from lurker_lab.suites.linux.linux_state import mount_inventory, storage_state
from lurker_lab.suites.freebsd.freebsd_state import GELI_ZFS_KEY, storage_restored as freebsd_storage_restored
from lurker_lab.suites.linux.linux_state import storage_restored as linux_storage_restored


class CleanupInventory:
    def __init__(self, case):
        self.case = case

    def __getattr__(self, name):
        return getattr(self.case, name)

    def operation(self, label, argv, cwd, environment, timeout_seconds=None):
        return self.case.cleanup_operation(label, argv, cwd, environment, timeout_seconds=timeout_seconds)


def registered_native_mount_matches(identity, mount, system):
    prefix = f'{system}-fsid:'
    if not isinstance(identity, str) or not identity.startswith(prefix):
        return False
    try:
        native = load_json(identity.removeprefix(prefix).encode())
        fsid = native['fsid']
        return (isinstance(fsid, list) and len(fsid) == 8 and all(type(value) is int and 0 <= value <= 255 for value in fsid)
                and mount['mount_id'] == 'fsid:' + bytes(fsid).hex() and native['source'] == mount['source']
                and native['target'] == mount['mountpoint'] and native['filesystem'] == mount['filesystem'])
    except (KeyError, TypeError, ValueError):
        return False


def runtime_root(name):
    """Observe the login account even when the CLI has a private test HOME."""
    import pwd
    uid = os.getuid()
    try:
        home = Path(pwd.getpwuid(uid).pw_dir)
    except KeyError as exc:
        raise ValueError('Missing login account') from exc
    if name not in ('run', 'session') or not home.is_absolute():
        raise ValueError('Invalid login runtime')
    info = home.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        raise ValueError('Unsafe login home')
    base = home.resolve(strict=True) / '.lurker'
    for path in (base, base / name):
        try:
            info = path.lstat()
        except FileNotFoundError:
            break
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('Unsafe Lurker directory')
    return base / name


def directory_runtime():
    return runtime_root('run') / 'folders'


def source_tracking(source):
    """Read only the login user's optional records for the exact granted source."""
    source = Path(source)
    try:
        root = runtime_root('session')
        if not root.exists():
            return {'state': 'absent'}
        found = None
        for entry in root.iterdir():
            # Lurker adds a numeric suffix when two sources have the same name.
            base, _, suffix = entry.name.rpartition('-')
            if entry.name != source.name and not (base == source.name and suffix.isdigit()):
                continue
            try:
                info = entry.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    continue
                path = entry / 'record'
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    continue
                row = load_json(bounded_regular_file(path, 65536))
            except (FileNotFoundError, ValueError, RecursionError):
                continue  # The product ignores incomplete records.
            if not isinstance(row, dict) or row.get('source') != str(source):
                continue
            if (found is not None or not isinstance(row.get('mapping'), str)
                    or not isinstance(row.get('name'), str) or row.get('owner') not in ('privileged', 'unprivileged')):
                return {'state': 'ambiguous'}
            found = {key: row[key] for key in ('mapping', 'name', 'owner')}
        return {'state': 'tracked', **found} if found else {'state': 'absent'}
    except (OSError, ValueError):
        return {'state': 'unavailable'}


def case_sessions(vault, point):
    root = directory_runtime()
    try:
        info = root.lstat()
    except FileNotFoundError:
        return []
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Directory runtime has unsafe ownership')
    selected = []
    for directory in root.iterdir():
        if not directory.name.startswith('session-'):
            continue
        parent = directory.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
            raise ValueError('Directory session has unsafe ownership')
        try:
            record = load_json(bounded_regular_file(directory / 'session.json', 65536))
        except FileNotFoundError:
            continue
        if not isinstance(record, dict):
            raise ValueError('Invalid directory session record')
        if record.get('source') == str(vault) or record.get('mountpoint') == str(point):
            selected.append(record)
    return selected


def geom_providers(inventory):
    # GEOM IDs are kernel addresses. Compare provider names and geometry across boots.
    root = ET.fromstring(inventory['geom']['xml'])
    return sorted((category.findtext('name'), provider.findtext('name'), provider.findtext('mediasize'),
                   provider.findtext('sectorsize')) for category in root.findall('class')
                  for provider in category.findall('geom/provider'))


def reboot_inventory_matches(system, before, after):
    if before.get('valid') is not True or after.get('valid') is not True:
        return False
    if system == 'FreeBSD':
        return before['mounts'] == after['mounts'] and geom_providers(before) == geom_providers(after)
    if system == 'OpenBSD':
        return openbsd_inventory_matches(before, after)
    if system != 'DragonFly':
        raise ValueError('Unexpected BSD reboot inventory')
    return all(before[name] == after[name] for name in ('mounts', 'disks', 'vnodes', 'mapper'))


@dataclass(frozen=True)
class PlatformAdapter:
    system: str
    observer: object

    def session_tracking(self):
        """Observe the tracking directory after a reboot without creating it."""
        try:
            root = runtime_root('session')
            try:
                descriptor = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
            except FileNotFoundError:
                return 'absent'
            try:
                info = os.fstat(descriptor)
                if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    return 'unsafe'
                with os.scandir(descriptor) as entries:
                    return 'empty' if next(entries, None) is None else 'occupied'
            finally:
                os.close(descriptor)
        except (OSError, ValueError):
            return 'unavailable'

    def inventory(self, case, inputs, identity, environment, label):
        if self.system == 'Linux':
            try:
                observed = {'valid': True, **storage_state()}
            except (OSError, ValueError):
                observed = {'valid': False, 'error': 'native Linux storage observation is unavailable'}
            case.add_evidence(label, observed)
            return None, observed
        if self.system == 'Darwin':
            return self.observer.capture_state(case, inputs, environment, label)
        return self.observer.capture_state(case, inputs, identity, environment, label)

    def restored(self, before, after, *, key=None, reboot=False):
        if reboot and self.system in {'OpenBSD', 'FreeBSD', 'DragonFly'}:
            return reboot_inventory_matches(self.system, before, after)
        if self.system == 'FreeBSD':
            return freebsd_storage_restored(before, after, zfs=key == GELI_ZFS_KEY)
        if self.system == 'Linux':
            return linux_storage_restored(before, after)
        return before.get('valid') is True and after.get('valid') is True and after == before

    def mount_present(self, point, probe=None):
        if self.system != 'Linux':
            if probe is None:
                raise ValueError('Missing native mount observer')
            return probe.mount_present(str(point))
        rows = mount_inventory(Path('/proc/self/mountinfo').read_text())
        matches = [row for row in rows if mount_unescape(row['mountpoint']) == str(point)]
        if len(matches) > 1:
            raise ValueError('More than one mount at the assigned path')
        return bool(matches)

    def directory_state(self, vault, point, probe=None):
        return {'mounted': self.mount_present(point, probe), 'sessions': len(case_sessions(vault, point))}

    def directory_processes(self, vault, point, backend, cipher, *, sessions=None):
        if sessions is None:
            sessions = case_sessions(vault, point)
        if not sessions:
            return []
        [session] = sessions
        if (session['source'] != str(vault) or session['mountpoint'] != str(point)
                or session['backend'] != backend
                or session['source_identity'] != {key: cipher[key] for key in ('device', 'inode')}):
            raise ValueError('The directory session changed')
        pids = [session[role]['pid'] for role in ('process', 'supervisor')]
        if any(type(pid) is not int or not 1 < pid < 2**31 for pid in pids) or pids[0] == pids[1]:
            raise ValueError('Invalid directory process identity')
        return pids

    def process(self, pid, probe=None):
        if type(pid) is not int or not 1 < pid < 2**31:
            raise ValueError('Invalid process ID')
        if probe is not None and self.system in {'FreeBSD', 'OpenBSD', 'NetBSD'}:
            return probe.process(pid)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return {'absent': True}
        signature = birth_signature(pid, 'UTC')
        if not signature:
            raise ValueError('Process identity is unavailable')
        return {'pid': pid, 'signature': signature, 'signature_tz': 'UTC'}


ADAPTERS = {system: PlatformAdapter(system, observer) for system, observer in (
    ('Linux', None), ('Darwin', macos_smoke), ('FreeBSD', freebsd_smoke),
    ('NetBSD', netbsd_smoke), ('OpenBSD', openbsd_smoke), ('DragonFly', dragonfly_smoke))}


def adapter_for(identity):
    if identity.system != platform.system() or identity.system != helper_system(identity.host_id):
        raise ValueError('storage observation requires the assigned native host system')
    return ADAPTERS[identity.system]


def untracked_source(case, source, label, *, required=False):
    """A refused operation must leave its own source untracked."""
    state = source_tracking(source)['state']
    case.add_evidence(label, {'state': state})
    if required and state != 'absent':
        case.block('setup', {'capability': 'untracked-case-source', 'available': False, 'state': state})
    return state == 'absent'


def restored(system, before, after, *, key=None):
    return ADAPTERS[system].restored(before, after, key=key)


def reboot_sessions(case, identity, listing):
    """Observe a missing OpenBSD registry without creating the login user's runtime."""
    if identity.system == 'OpenBSD':
        state = adapter_for(identity).session_tracking()
        case.add_evidence('reboot-session-tracking', {'state': state})
        if state == 'absent':
            return []
        if state not in ('empty', 'occupied'):
            raise ValueError('Cannot verify the session directory after restart')
    return listing('reboot-sessions-before')


def capture_storage(case, inputs, identity, environment, label, *, cleanup=False):
    current = CleanupInventory(case) if cleanup else case
    return adapter_for(identity).inventory(current, inputs, identity, environment, label)
