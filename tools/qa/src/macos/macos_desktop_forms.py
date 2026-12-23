"""Check the installed Mac forms with native input and fixed regions of the window."""

import os
from pathlib import Path
import stat
import time

from lurker_lab.common.records import bounded_regular_file
from .macos_window_capture import HEIGHT, WIDTH, encode_png


# Centers in points at 100 percent. The navigation tests use 80 percent to expose
# the last row. Skip Sessions because it can show records from the login account.
TABS = {
    'vault': (('create', 133), ('open', 171), ('close', 209), ('mount', 247), ('unmount', 285),
              ('change-key', 445), ('test-key', 483), ('generate-passphrase', 563),
              ('generate-key-file', 601), ('metadata-dump', 681), ('benchmark', 761), ('check', 841)),
    'directory': (('create', 133), ('mount', 171), ('unmount', 209), ('change-key', 369),
                  ('generate-passphrase', 449), ('metadata-dump', 529), ('metadata-backup', 567),
                  ('metadata-restore', 605), ('benchmark', 685), ('check', 765)),
    'file': (('encrypt', 133), ('decrypt', 171), ('generate-passphrase', 251), ('generate-key-file', 289),
             ('generate-key-pair', 327), ('metadata-dump', 407), ('recipient-list', 487),
             ('recipient-export', 525), ('recipient-set', 563), ('signature-create', 643),
             ('signature-verify', 681), ('benchmark', 761), ('check', 841)),
    'shredder': (('scramble', 133), ('shred', 171)),
}
SCREENSHOTS = ('vault-create', 'vault-light', 'vault-advanced', 'directory-create',
               'file-encrypt', 'file-recipient', 'shredder-scramble')
STEPS = (
    'vault-create', 'vault-light', 'vault-dark', 'appearance-menu', 'system-selected',
    'appearance-reopened', 'dark-selected', 'vault-advanced', 'override-on', 'override-off',
    'filesystem-menu', 'exfat-selected', 'filesystem-reopened', 'apfs-default',
    'advanced-closed', 'show-new', 'hide-new', 'show-confirm', 'hide-confirm',
    'size-edited', 'size-reset', 'empty-source-refused', 'escape-dismissed',
    'empty-source-repeated', 'done-dismissed',
    'method-menu', 'veracrypt-selected', 'method-reset', 'directory-create', 'file-encrypt',
    'credential-menu', 'file-recipient', 'credential-reset', 'shredder-scramble', 'empty-shredder-disabled',
    'zoom-out', 'zoom-minimum',
    *(tab + '-' + action + '-form' for tab, rows in TABS.items() for action, _ in rows),
    'zoom-in', 'zoom-reset',
)


def region(frame, x, y, width, height):
    start = (WIDTH * y + x) * 3
    return b''.join(frame[n:n + width * 3] for n in range(start, start + WIDTH * height * 3, WIDTH * 3))


def red(pixel):
    r, g, b = pixel
    return r > 80 and 2 * r > 3 * max(g, b)


def red_count(frame, *box):
    data = region(frame, *box)
    return sum(red(data[i:i + 3]) for i in range(0, len(data), 3))


def bright(data):
    return sum(value > 185 for value in data[1::3])


def changed(frame, before, *box, minimum=50):
    current, original = region(frame, *box), region(before, *box)
    return sum(abs(a - b) > 35 for a, b in zip(current[1::3], original[1::3])) > minimum


def tab_x(tab, zoom):
    return round(WIDTH / 2 + (124.5 * tab - 103) * zoom)


def selected(frame, tab, y, zoom=1, previous=None):
    if len(frame) != WIDTH * HEIGHT * 3:
        return False
    # A selected tab, an active red navigation row and a new, nonempty heading
    # are independent witnesses. A delivered mouse event alone cannot pass.
    tab_color = region(frame, tab_x(tab, zoom), round(24 * zoom), 1, 1)
    box = (round(294 * zoom), round(94 * zoom), 440, round(52 * zoom))
    return (min(tab_color) > 48 and max(tab_color) < 100
            and all(red(region(frame, 20, round((y + dy) * zoom), 1, 1)) for dy in (-14, 0, 14))
            and bright(region(frame, *box)) > 80 and (previous is None or changed(frame, previous, *box)))


def appearance(home, name):
    # Lurker publishes the preference by renaming a temporary file. Observe
    # only the final name. A directory scan can race the rename.
    root = Path(home)
    path = root / '.config/lurker/appearance'
    try:
        for directory in (root, root / '.config', path.parent):
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise ValueError('The Mac preference directory is unsafe')
        info = path.lstat()
        if info.st_mode != 0o100600 or info.st_uid != os.getuid() or info.st_nlink != 1:
            return False
        data = bounded_regular_file(path, 8)
        return data == (name + '\n').encode('ascii') and os.path.samestat(info, path.lstat())
    except FileNotFoundError:
        return False


class MacDesktopForms:
    def __init__(self, ui, capture, home):
        self.ui, self.capture, self.home = ui, capture, home
        self.completed, self.images = [], {}

    def observe(self, name, predicate, point=None):
        if name != STEPS[len(self.completed)]:
            raise ValueError('Mac form sequence changed')
        if point:
            self.ui.click(*point)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            pixels = self.capture(self.ui)
            if predicate(pixels):
                if name in SCREENSHOTS:
                    self.images[name] = encode_png(pixels)
                self.completed.append(name)
                return pixels
            time.sleep(0.1)
        raise ValueError(f'Mac form did not reach the expected state {name}')

    def run(self):
        def vault(frame):
            return selected(frame, 0, 133) and red(region(frame, 932, 781, 1, 1))

        start = self.observe('vault-create', vault)
        self.observe('vault-light', lambda f: min(region(f, 260, 120, 1, 1)) > 220
                     and max(region(f, 4, 120, 1, 1)) < 45 and appearance(self.home, 'light'), (190, 36))
        self.observe('vault-dark', lambda f: vault(f) and appearance(self.home, 'dark'), (190, 36))
        menu = (82, 66, 134, 106)
        self.observe('appearance-menu', lambda f: changed(f, start, *menu), (220, 36))
        system = self.observe('system-selected', lambda f: red(region(f, 168, 133, 1, 1))
                              and appearance(self.home, 'system'), (115, 82))
        self.observe('appearance-reopened', lambda f: changed(f, system, *menu), (220, 36))
        self.observe('dark-selected', lambda f: vault(f) and appearance(self.home, 'dark'), (115, 156))
        advanced = (314, 562, 165, 90)
        flag = (480, 615, 40, 48)
        self.observe('vault-advanced', lambda f: bright(region(f, *advanced)) > 60, (360, 525))
        self.observe('override-on', lambda f: red_count(f, *flag) > 50, (510, 636))
        defaults = self.observe('override-off', lambda f: red_count(f, *flag) == 0, (510, 636))

        def filesystem_menu(frame):
            # Wait for the two native options. Unavailable rows use gray text.
            return all(bright(region(frame, 500, y, 100, 26)) > 40 for y in (378, 416))

        format_name = (500, 570, 120, 27)
        self.observe('filesystem-menu', filesystem_menu, (1060, 583))
        self.observe('exfat-selected', lambda f: not filesystem_menu(f)
                     and changed(f, defaults, *format_name), (800, 429))
        self.observe('filesystem-reopened', filesystem_menu, (1060, 583))
        self.observe('apfs-default', lambda f: not filesystem_menu(f)
                     and not changed(f, defaults, *format_name), (800, 391))
        self.observe('advanced-closed', lambda f: region(f, *advanced) == region(start, *advanced), (360, 525))
        # Both passphrase fields stay empty. Check each icon in both positions.
        for field, y in (('new', 412), ('confirm', 470)):
            icon = (1040, y - 12, 54, 24)
            shown = self.observe('show-' + field, lambda f: changed(f, start, *icon, minimum=18), (1068, y))
            self.observe('hide-' + field, lambda f: changed(f, shown, *icon, minimum=18), (1068, y))
        self.ui.field(355, '512MiB')
        size = (502, 343, 165, 24)
        self.observe('size-edited', lambda f: bright(region(f, *size)) > 30)
        self.observe('size-reset', lambda f: bright(region(f, *size)) < 25, (850, 781))

        def refused(frame):
            return not vault(frame) and red_count(frame, 275, 240, 270, 60) > 30

        self.observe('empty-source-refused', refused, (1004, 781))
        self.ui.dismiss()
        self.observe('escape-dismissed', vault)
        self.observe('empty-source-repeated', refused, (1004, 781))
        self.observe('done-dismissed', vault, (831, 551))
        method = (864, 203, 190, 26)
        self.observe('method-menu', lambda f: changed(f, start, 925, 246, 120, 100), (1060, 216))
        self.observe('veracrypt-selected', lambda f: changed(f, start, *method), (1060, 290))
        self.observe('method-reset', lambda f: not changed(f, start, *method), (850, 781))

        self.observe('directory-create', lambda f: selected(f, 1, 133, previous=start), (tab_x(1, 1), 36))
        file_view = self.observe('file-encrypt', lambda f: selected(f, 2, 133), (tab_x(2, 1), 36))
        credential = (864, 349, 190, 25)
        self.observe('credential-menu', lambda f: changed(f, file_view, 925, 390, 120, 54), (1060, 362))
        self.observe('file-recipient', lambda f: changed(f, file_view, *credential)
                     and changed(f, file_view, 314, 535, 170, 100), (1060, 440))
        self.observe('credential-reset', lambda f: not changed(f, file_view, *credential), (850, 781))
        empty = self.observe('shredder-scramble', lambda f: selected(f, 3, 133)
                             and not red(region(f, 932, 781, 1, 1)), (tab_x(3, 1), 36))
        self.observe('empty-shredder-disabled', lambda f: region(f, 280, 90, 780, 630)
                     == region(empty, 280, 90, 780, 630), (1004, 781))
        self.navigation()

    def navigation(self):
        self.observe('zoom-out', lambda f: selected(f, 3, 133, 0.9), (1042, 36))
        self.observe('zoom-minimum', lambda f: selected(f, 3, 133, 0.8), (1054, 32))
        previous = None
        for tab, (name, rows) in enumerate(TABS.items()):
            for action, y in rows:
                point = (tab_x(tab, 0.8), 29) if y == 133 else (60, round(y * 0.8))
                previous = self.observe(name + '-' + action + '-form',
                                        lambda f: selected(f, tab, y, 0.8, previous), point)
        self.observe('zoom-in', lambda f: selected(f, 3, 171, 0.9), (1130, 29))
        self.observe('zoom-reset', lambda f: selected(f, 3, 171), (1090, 32))
