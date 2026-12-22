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


def directory_runtime():
    if platform.system() == 'Darwin':
        import subprocess
        cache = subprocess.check_output(['/usr/bin/getconf', 'DARWIN_USER_CACHE_DIR'], text=True).strip()
        return Path(cache) / 'lurker-run/folders'
    uid = str(os.getuid())
    if platform.system() == 'Linux':
        # The private CLI environment does not set XDG_RUNTIME_DIR.
        base = Path('/run/lurker-run')
        root = base / uid if os.path.lexists(base) else Path('/tmp/lurker') / uid / 'lurker-run'
        return root / 'folders'
    return Path('/var/run/lurker-run') / uid / 'folders'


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

    def directory_processes(self, vault, point, backend, cipher):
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


def restored(system, before, after, *, key=None):
    return ADAPTERS[system].restored(before, after, key=key)


def capture_storage(case, inputs, identity, environment, label, *, cleanup=False):
    current = CleanupInventory(case) if cleanup else case
    return adapter_for(identity).inventory(current, inputs, identity, environment, label)
