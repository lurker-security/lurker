"""Private, fixed-region observations of the installed light Slint controls."""

from dataclasses import dataclass
import subprocess
import time

from lurker_lab.common.records import sha256_file

from .macos_start_text import approved_capture_probe


@dataclass(frozen=True)
class Colors:
    red: int
    green: int
    neutral: int
    white: int

    @property
    def button(self):
        if self.red >= 90 and self.neutral < 90:
            return 'enabled'
        if self.neutral >= 90 and self.white < 12:
            return 'disabled'
        return 'unavailable'


def colors(pixels):
    red = green = neutral = white = 0
    for r, g, b in pixels:
        red += r >= 100 and r - g >= 32 and r - b >= 16
        green += g >= 65 and g - r >= 15 and g - b >= 5
        neutral += abs(r - g) <= 12 and abs(g - b) <= 12
        white += min(r, g, b) >= 245
    return Colors(red, green, neutral, white)


def create_rows(strip):
    # Apple uses a fixed cipher and no partition selector. Locate the four
    # pairs of 34-point edit borders before typing, within the known form.
    lines = [220 + y for y in range(550) if all(max(rgb) < 240 for rgb in strip[y*4:y*4+4])]
    centers = {(a + b + 1) // 2 for a in lines for b in lines if 32 <= b - a <= 35}
    rows = []
    for low, high in ((255, 355), (356, 450), (610, 675), (705, 735)):
        candidates = sorted(y for y in centers if low <= y <= high)
        if not candidates or candidates[-1] - candidates[0] > 2:
            raise ValueError('Mac Apple image form has no unique field layout')
        rows.append(candidates[len(candidates) // 2])
    if any(not 60 <= rows[i + 1] - rows[i] <= 90 for i in (0, 2)):
        raise ValueError('Mac Apple image field spacing changed')
    return rows


class MacStorageControls:
    def __init__(self, owner, compiled, directory, desktop_digest):
        self.owner, self.compiled, self.directory = owner, compiled, directory
        self.desktop_digest = desktop_digest
        window = owner.window
        if window['width'] != 1340 or not 860 <= window['height'] <= 940:
            raise ValueError('unsupported Mac desktop window geometry')
        self.title = window['height'] - 860

    def pixels(self, region, width, height):
        binary = approved_capture_probe(self.compiled, self.directory)
        target = self.owner.target()
        result = subprocess.run([str(binary), str(target['pid']), str(target['window']), '--control', region],
                                capture_output=True, timeout=10, check=False)
        header = f'P6\n{width} {height}\n255\n'.encode()
        if (result.returncode or result.stderr or not result.stdout.startswith(header)
                or len(result.stdout) != len(header) + width * height * 3 or self.owner.target() != target):
            raise ValueError('Mac control region or original window unavailable')
        data = result.stdout[len(header):]
        return list(zip(data[::3], data[1::3], data[2::3]))

    def sample(self, region, width, height):
        return colors(self.pixels(region, width, height))

    def locate_create(self):
        self.rows = create_rows(self.pixels('layout', 4, 550))
        return self.rows

    def create(self):
        if self.sample('palette', 6, 6).white != 36:
            return None
        button = self.sample('create', 6, 16).button
        suffix = self.pixels('confirm', 54, 52)
        offset = (self.rows[-1] - 695 - 8) * 54
        indicator = colors(suffix[offset:offset + 16 * 54])
        if button == 'enabled' and indicator.green >= 8 and not indicator.red:
            return 'matches-enabled'
        if button == 'disabled' and not indicator.green and not indicator.red:
            return 'empty-disabled'
        return None

    def manage(self):
        if self.sample('palette', 6, 6).white != 36 or self.sample('manage', 3, 10).red < 20:
            return None
        icon = self.sample('icon', 12, 18)
        badge = self.sample('badge', 8, 8)
        lock = self.sample('lock', 6, 16)
        if self.sample('second', 12, 18).red:
            return None
        if icon.neutral == 216 and icon.white == 60 and not badge.green and not lock.red:
            return 'empty-' + self.sample('unlock', 6, 16).button
        if icon.red >= 32 and badge.green >= 20:
            if lock.button == 'enabled':
                return 'one-rw-expanded'
            if lock.white == 96 and self.sample('background', 6, 16).white == 96:
                return 'one-rw-collapsed'
        return None

    def wait(self, observe, *expected):
        deadline, previous = time.monotonic() + 60, None
        while time.monotonic() < deadline:
            state = observe()
            if state in expected and previous == state and time.monotonic() < deadline:
                return state
            previous = state
            time.sleep(0.05)
        raise ValueError('Mac control state did not settle')

    def click(self, x, y):
        if sha256_file(self.owner.binary) != self.desktop_digest:
            raise ValueError('Mac desktop executable changed before input')
        self.owner.click(x, y + self.title)

    def field(self, x, y, value):
        self.click(x, y)
        if x == 600:
            # Require the accent focus ring on the intended input, especially
            # before releasing a password. No editable value leaves the app.
            strip = self.pixels('focus', 15, 550)
            start = (y - 220 - 8) * 15
            if colors(strip[start:start+16*15]).red < 12:
                raise ValueError('Mac storage field focus not confirmed')
        self.owner.select_all()
        self.owner.text(value)
