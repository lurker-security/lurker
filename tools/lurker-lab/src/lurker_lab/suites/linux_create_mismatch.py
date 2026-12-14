"""Script the installed X11 create form's mismatch control, without OCR.

This flow does not prove helper-action absence or complete S07. The caller must
verify native resources, private-home contents, normal cancellation and cleanup.
"""

from pathlib import Path
import secrets
import time

from lurker_lab.common.source import private_directory
from .x11_input_owner import DesktopInputUnavailable


CREATE_LAYOUTS = {
    'Linux': ('linux_create_state', 344, 416, 658, 725, b'refused.luks'),
    'FreeBSD': ('freebsd_create_state', 366, 436, 660, 726, b'refused.geli'),
    'NetBSD': ('netbsd_create_state', 357, 442, 644, 721, b'refused.cgd'),
    'DragonFly': ('dragonfly_create_state', 344, 416, 658, 725, b'refused.luks'),
    'OpenBSD': ('openbsd_create_state', 357, 442, 644, 721, b'refused.softraid'),
}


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


def linux_create_mismatch(owner, directory, *, system='Linux'):
    """Verify both fields before the refusal attempt and after the click."""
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

    if system not in CREATE_LAYOUTS:
        raise ValueError('desktop create form has no frozen native layout')
    _, location_y, filename_y, password_y, confirmation_y, filename = CREATE_LAYOUTS[system]
    original = directory.lstat()

    def unchanged():
        current = directory.lstat()
        if (any(getattr(current, name) != getattr(original, name)
                for name in ('st_dev', 'st_ino', 'st_mtime_ns', 'st_ctime_ns')) or list(directory.iterdir())):
            raise DesktopInputUnavailable('desktop-create-target-directory-changed')

    def verify(phase, expected, *, point=None):
        if point is not None:
            owner.dispatch({'action': 'click', 'x': point[0], 'y': point[1]})
        owner.dispatch({'action': 'key', 'key': 'select-all'})
        owner.dispatch({'action': 'key', 'key': 'copy'})
        state = owner.checkpoint(expected_selection=expected)
        facts['phases'].append({'phase': phase, 'input_count': state['input_count']})

    owner.checkpoint()
    if system == 'FreeBSD':
        owner.dispatch({'action': 'scroll', 'direction': 'down', 'count': 10, 'x': 1000, 'y': 610})
    _field(owner, 600, location_y, location)
    _field(owner, 550, filename_y, filename)
    _field(owner, 600, password_y, password)
    _field(owner, 600, confirmation_y, different)
    # Read the fields back after all four edits. Each successive comparison
    # expects a different value so a stale selection cannot pass the next one.
    verify('password', password, point=(600, password_y))
    verify('unequal-confirmation', different, point=(600, confirmation_y))
    verify('location', location, point=(600, location_y))
    verify('filename', filename, point=(550, filename_y))
    _field(owner, 600, confirmation_y, password)
    verify('equal-confirmation-control', password)
    _field(owner, 602, confirmation_y, different)
    verify('unequal-restored', different)
    verify('password-retained', password, point=(600, password_y))
    unchanged()
    owner.dispatch({'action': 'click', 'x': 1090, 'y': 788})
    verify('unequal-after-click', different, point=(600, confirmation_y))
    verify('password-after-click', password, point=(600, password_y))
    unchanged()
    facts['target_directory_unchanged'] = True
    return facts
