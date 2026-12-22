"""Select existing native read-only storage observers for frontend cases."""

import platform

from lurker_lab.suites.dragonfly import dragonfly_smoke
from lurker_lab.suites.freebsd import freebsd_smoke
from lurker_lab.suites.macos import macos_smoke
from lurker_lab.suites.netbsd import netbsd_smoke
from lurker_lab.suites.openbsd import openbsd_smoke
from lurker_lab.suites.interfaces.helper_recipe import helper_system
from lurker_lab.suites.linux.linux_state import storage_state
from lurker_lab.suites.freebsd.freebsd_state import GELI_ZFS_KEY, storage_restored as freebsd_storage_restored
from lurker_lab.suites.linux.linux_state import storage_restored as linux_storage_restored


def restored(system, before, after, *, key=None):
    if system == 'FreeBSD':
        return freebsd_storage_restored(before, after, zfs=key == GELI_ZFS_KEY)
    if system == 'Linux':
        return linux_storage_restored(before, after)
    return before.get('valid') is True and after.get('valid') is True and after == before


class CleanupInventory:
    def __init__(self, case):
        self.case = case

    def __getattr__(self, name):
        return getattr(self.case, name)

    def operation(self, label, argv, cwd, environment, timeout_seconds=None):
        return self.case.cleanup_operation(label, argv, cwd, environment, timeout_seconds=timeout_seconds)


def capture_storage(case, inputs, identity, environment, label, *, cleanup=False):
    if identity.system != platform.system() or identity.system != helper_system(identity.host_id):
        raise ValueError('storage observation requires the assigned native host system')
    current = CleanupInventory(case) if cleanup else case
    if identity.system == 'Linux':
        try:
            observed = {'valid':True, **storage_state()}
        except (OSError, ValueError):
            observed = {'valid':False, 'error':'native Linux storage observation is unavailable'}
        current.add_evidence(label, observed)
        return None, observed
    if identity.system == 'Darwin':
        return macos_smoke.capture_state(current, inputs, environment, label)
    module = {'FreeBSD':freebsd_smoke, 'DragonFly':dragonfly_smoke,
              'NetBSD':netbsd_smoke, 'OpenBSD':openbsd_smoke}[identity.system]
    return module.capture_state(current, inputs, identity, environment, label)
