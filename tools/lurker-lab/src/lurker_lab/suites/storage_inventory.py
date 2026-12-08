"""Select existing native read-only storage observers for frontend cases."""

import platform

from . import dragonfly_smoke, freebsd_smoke, macos_smoke, netbsd_smoke, openbsd_smoke
from .helper_recipe import helper_system
from .linux_state import storage_state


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
