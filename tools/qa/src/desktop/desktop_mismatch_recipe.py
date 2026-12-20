"""Freeze native S07 procedures."""

from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for


def desktop_mismatch_recipe(host):
    bsd = {'freebsd': 'FreeBSD', 'netbsd': 'NetBSD', 'dragonflybsd': 'DragonFly', 'openbsd': 'OpenBSD'}
    if host not in LINUX and host not in bsd:
        raise ValueError('desktop mismatch requires an assigned X11 host with native observation')
    parts = key_for(host, 'S07').split('/')
    parts[6], parts[7], parts[8], parts[-1] = 'mixed', 'desktop', 'unequal-confirmation', 'x11-create-mismatch'
    names = ('installed-artifact-match', 'installed-desktop-admitted', 'installed-helper-admitted',
             'storage-inventory-readable', 'display-observer-compiled',
             'display-run-completed', 'display-result-valid', 'private-input-completed',
             'mismatch-fields-confirmed', 'target-directory-preserved', 'private-home-unchanged',
             'original-desktop-closed', 'helper-execution-absence', 'helper-processes-closed',
             'desktop-mismatch-passed', 'installed-source-unchanged', 'storage-unchanged')
    return {'schema': 1, 'key': '/'.join(parts), 'id': 'S07', 'host': host, 'suite': 'smoke',
            'operation': 'desktop-mismatch', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'installed', 'privilege': 'mixed', 'phase': 'exercise',
            'cleanup': 'release-desktop-helper-observer-and-inventory', 'assertions': [assertion(name) for name in names],
            'parameters': {'system': bsd.get(host, 'Linux'), 'display': 'private-authenticated-x11',
                           'backend': 'winit-software', 'profile': '1160x820-100-percent',
                           'close_protocol': 'WM_DELETE_WINDOW', 'application_signals': 'forbidden',
                           'helper_observation': ('inherited-desktop-ktrace-two-controls' if host in bsd
                                                  else 'exact-inode-fanotify-two-controls')}}


def macos_desktop_mismatch_recipe():
    parts = key_for('macos', 'S07').split('/')
    parts[6], parts[7], parts[8], parts[-1] = 'mixed', 'desktop', 'unequal-confirmation', 'macos-create-mismatch'
    names = ('installed-artifact-match', 'installed-desktop-admitted', 'installed-helper-admitted',
             'display-input-approved', 'storage-inventory-readable', 'owned-window-visible',
             'focused-window-confirmed', 'private-input-completed', 'mismatch-submit-delivered',
             'target-directory-preserved', 'private-home-unchanged', 'original-desktop-closed',
             'helper-execution-absence', 'helper-processes-closed', 'desktop-mismatch-passed',
             'installed-source-unchanged', 'storage-unchanged')
    return {'schema': 1, 'key': '/'.join(parts), 'id': 'S07', 'host': 'macos', 'suite': 'smoke',
            'operation': 'macos-desktop-mismatch', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for('macos', 'B05')], 'fixture': 'installed', 'privilege': 'mixed', 'phase': 'exercise',
            'cleanup': 'release-desktop-helper-observer-and-inventory', 'assertions': [assertion(name) for name in names],
            'parameters': {'system': 'Darwin', 'display': 'macos-console', 'backend': 'winit-software',
                           'profile': 'macos-1160x820', 'input_channel': 'pid-coregraphics',
                           'close_protocol': 'AXPress', 'application_signals': 'forbidden',
                           'helper_observation': 'exact-installed-path-eslogger-two-controls'}}
