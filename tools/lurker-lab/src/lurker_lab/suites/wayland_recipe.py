"""Freeze the installed L07 Wayland window, native input, and normal close."""

from .catalog import LINUX, assertion, key_for


def wayland_recipe(host):
    if host not in LINUX:
        raise ValueError('L07 requires an assigned Linux host')
    fields = key_for(host, 'L07').split('/')
    fields[6], fields[7], fields[-1] = 'login-user', 'desktop', 'wayland-headless'
    assertions = ('installed-artifact-match', 'installed-desktop-admitted', 'software-renderer-build',
                  'native-wayland-tools-ready', 'private-wayland-display-ready', 'original-wayland-window-mapped',
                  'software-toplevel-presented', 'original-wayland-window-received-input', 'original-wayland-window-closed',
                  'installed-source-unchanged', 'cleanup-complete')
    return {'schema': 1, 'key': '/'.join(fields), 'id': 'L07', 'host': host, 'suite': 'platform',
            'operation': 'wayland-desktop', 'artifact_kind': 'installed', 'timeout_seconds': 240,
            'requires': [key_for(host, 'B05')], 'fixture': 'installed', 'privilege': 'login-user', 'phase': 'exercise',
            'cleanup': 'release-private-wayland-display', 'assertions': [assertion(name) for name in assertions],
            'parameters': {'display': 'private-headless-wayland', 'backend': 'winit-software', 'compositor': 'sway-pixman',
                           'input': 'virtual-keyboard-tab', 'close_protocol': 'xdg_toplevel.close',
                           'application_signals': 'forbidden'}}
