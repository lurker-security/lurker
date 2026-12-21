"""Script the installed X11 create form's mismatch control, without OCR.

This flow does not prove helper-action absence or complete S07. The caller must
verify native resources, private-home contents, normal cancellation and cleanup.
"""

from pathlib import Path
import secrets
import time

from lurker_lab.common.source import private_directory
from lurker_lab.suites.desktop.x11_input_owner import DesktopInputUnavailable


# The credential selector adds one 56px row for methods that take a key file.
CREATE_LAYOUTS = {
    'Linux': (403, 461, 519, 577, b'refused.luks'),
    'FreeBSD': (353, 411, 468, 526, b'refused.geli'),
    'NetBSD': (297, 355, 412, 470, b'refused.cgd'),
    'DragonFly': (353, 411, 468, 526, b'refused.luks'),
    'OpenBSD': (297, 355, 412, 470, b'refused.softraid'),
}


def _field(owner, x, y, value):
    owner.dispatch({'action': 'click', 'x': x, 'y': y})
    owner.dispatch({'action': 'key', 'key': 'select-all'})
    owner.dispatch({'action': 'text', 'text': value})


def source_field(owner, system, y, path):
    _field(owner, 600, y, path)
    if system == 'Linux':
        # The LUKS preview waits 140 ms before it starts. The Mode row
        # changes height while the preview checks the new source.
        time.sleep(0.5)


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
    location_y, size_y, password_y, confirmation_y, filename = CREATE_LAYOUTS[system]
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
    source_field(owner, system, location_y, location + filename)
    _field(owner, 550, size_y, b'512MiB')
    _field(owner, 600, password_y, password)
    _field(owner, 600, confirmation_y, different)
    # Read the fields back after all four edits. Each successive comparison
    # expects a different value so a stale selection cannot pass the next one.
    verify('password', password, point=(600, password_y))
    verify('unequal-confirmation', different, point=(600, confirmation_y))
    verify('destination', location + filename, point=(600, location_y))
    verify('size', b'512MiB', point=(550, size_y))
    _field(owner, 600, confirmation_y, password)
    verify('equal-confirmation-control', password)
    _field(owner, 602, confirmation_y, different)
    verify('unequal-restored', different)
    verify('password-retained', password, point=(600, password_y))
    unchanged()
    owner.dispatch({'action': 'click', 'x': 1004, 'y': 780})
    owner.dispatch({'action': 'key', 'key': 'escape'})
    verify('unequal-after-click', different, point=(600, confirmation_y))
    verify('password-after-click', password, point=(600, password_y))
    unchanged()
    facts['target_directory_unchanged'] = True
    return facts
