"""Script the installed X11 create form's mismatch control, without OCR.

This flow does not prove helper-action absence or complete S07. The caller must
verify native resources, private-home contents, normal cancellation and cleanup.
"""

from pathlib import Path
import secrets
import time

from lurker_lab.common.source import private_directory
from .x11_input_owner import DesktopInputUnavailable


def _wait(observe_state, confirmation, enabled, timeout):
    expected = {'light_palette': True, 'create_enabled': enabled, 'create_disabled': not enabled,
                'confirmation': confirmation}
    deadline, consecutive = time.monotonic() + timeout, 0
    while time.monotonic() < deadline:
        state = observe_state()
        consecutive = consecutive + 1 if state == expected else 0
        if consecutive == 2:
            return expected
        time.sleep(0.05)
    raise DesktopInputUnavailable('desktop-create-controls-did-not-settle')


def _field(owner, x, y, value):
    owner.dispatch({'action': 'click', 'x': x, 'y': y})
    owner.dispatch({'action': 'key', 'key': 'select-all'})
    owner.dispatch({'action': 'text', 'text': value})


def linux_create_mismatch(owner, directory, *, step_timeout=3, system='Linux'):
    """Calibrate both states, restore mismatch, and click only a disabled Create."""
    if type(step_timeout) not in (int, float) or not 0.1 <= step_timeout <= 5:
        raise ValueError('desktop create-state deadline is outside its bound')
    try:
        directory = Path(directory)
        if not directory.is_absolute():
            raise ValueError('absolute private target required')
        directory = private_directory(directory)
        location = (str(directory) + '/').encode('ascii')
        if list(directory.iterdir()) or any(value < 32 or value > 126 for value in location):
            raise ValueError('private empty target required')
    except (OSError, ValueError, UnicodeError):
        raise DesktopInputUnavailable('desktop-create-private-target-unavailable') from None
    password = secrets.token_urlsafe(24).encode('ascii')
    different = secrets.token_urlsafe(24).encode('ascii')
    while different == password:
        different = secrets.token_urlsafe(24).encode('ascii')
    facts = {'schema': 1, 'phases': [], 'target_directory_unchanged': False,
             'cancellation': 'normal-window-close-required', 'helper_action_absence': 'unverified'}

    layouts = {
        'Linux': ('linux_create_state', 344, 416, 658, 725, b'refused.luks'),
        'FreeBSD': ('freebsd_create_state', 366, 436, 660, 726, b'refused.geli'),
        'NetBSD': ('netbsd_create_state', 357, 442, 644, 721, b'refused.cgd'),
        'DragonFly': ('dragonfly_create_state', 344, 416, 658, 725, b'refused.luks'),
        'OpenBSD': ('openbsd_create_state', 357, 442, 644, 721, b'refused.softraid'),
    }
    if system not in layouts:
        raise ValueError('desktop create form has no frozen native layout')
    method, location_y, filename_y, password_y, confirmation_y, filename = layouts[system]
    observe_state = getattr(owner, method)

    def observe(phase, confirmation, enabled):
        state = _wait(observe_state, confirmation, enabled, step_timeout)
        facts['phases'].append({'phase': phase, 'controls': state})

    if system == 'FreeBSD':
        owner.dispatch({'action': 'scroll', 'direction': 'down', 'count': 10, 'x': 1000, 'y': 610})
    observe('initial-empty', 'empty', False)
    _field(owner, 600, location_y, location)
    _field(owner, 550, filename_y, filename)
    _field(owner, 600, password_y, password)
    _field(owner, 600, confirmation_y, different)
    observe('unequal-confirmation', 'mismatch', False)
    _field(owner, 600, confirmation_y, password)
    observe('equal-confirmation-control', 'matches', True)
    # Do not submit the positive calibration. Restore an independently generated
    # unequal confirmation and require its disabled state before the only click.
    _field(owner, 600, confirmation_y, different)
    observe('unequal-restored', 'mismatch', False)
    owner.dispatch({'action': 'click', 'x': 1090, 'y': 788})
    observe('create-refused', 'mismatch', False)
    if list(directory.iterdir()):
        raise DesktopInputUnavailable('desktop-create-target-directory-changed')
    facts['target_directory_unchanged'] = True
    return facts
