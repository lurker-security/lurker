"""Freeze native S07 procedures and the shared Mac policy result."""

from .catalog import LINUX, assertion, key_for


def desktop_mismatch_recipe(host):
    bsd = {'freebsd': 'FreeBSD', 'netbsd': 'NetBSD', 'dragonflybsd': 'DragonFly', 'openbsd': 'OpenBSD'}
    if host not in LINUX and host not in bsd:
        raise ValueError('desktop mismatch requires an assigned X11 host with native observation')
    parts = key_for(host, 'S07').split('/')
    parts[6], parts[7], parts[8], parts[-1] = 'mixed', 'desktop', 'unequal-confirmation', 'x11-create-mismatch'
    names = ('installed-artifact-match', 'installed-desktop-admitted', 'installed-helper-admitted',
             'software-renderer-build', 'storage-inventory-readable', 'display-observer-compiled',
             'display-run-completed', 'display-result-valid', 'private-input-completed',
             'mismatch-controls-observed', 'target-directory-preserved', 'private-home-unchanged',
             'original-desktop-closed', 'helper-execution-absence', 'helper-processes-closed',
             'desktop-mismatch-passed', 'installed-source-unchanged', 'storage-unchanged')
    return {'schema': 1, 'key': '/'.join(parts), 'id': 'S07', 'host': host, 'suite': 'smoke',
            'operation': 'desktop-mismatch', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'installed', 'privilege': 'mixed', 'phase': 'exercise',
            'cleanup': 'release-desktop-helper-observer-and-inventory', 'assertions': [assertion(name) for name in names],
            'parameters': {'system': bsd.get(host, 'Linux'), 'display': 'private-authenticated-x11',
                           'backend': 'winit-software', 'profile': 'light-1340x860-100-percent',
                           'close_protocol': 'WM_DELETE_WINDOW', 'application_signals': 'forbidden',
                           'helper_observation': ('inherited-desktop-ktrace-two-controls' if host in bsd
                                                  else 'exact-inode-fanotify-two-controls')}}


def macos_desktop_mismatch_recipe():
    parts = key_for('macos', 'S07').split('/')
    parts[6], parts[7], parts[8], parts[-1] = 'mixed', 'desktop', 'unequal-confirmation', 'negative-policy-blocked'
    return {'schema': 1, 'key': '/'.join(parts), 'id': 'S07', 'host': 'macos', 'suite': 'smoke',
            'operation': 'macos-desktop-mismatch-policy', 'artifact_kind': 'installed', 'timeout_seconds': 60,
            'requires': [], 'fixture': 'installed', 'privilege': 'mixed', 'phase': 'exercise',
            'cleanup': 'policy-no-change', 'assertions': [assertion('native-negative-procedure-completed')],
            'parameters': {'negative_tests_permitted': False}}
