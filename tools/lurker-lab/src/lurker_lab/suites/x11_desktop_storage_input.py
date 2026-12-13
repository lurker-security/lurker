"""Fixed desktop storage UI actions; the caller verifies the native fixture and payload."""

import os
from pathlib import Path
import re
import stat
import time

from .desktop_exec import DesktopAppendExecActivity, DesktopExecActivity
from .dragonfly_mount import DRAGONFLY_FIXTURE_BASE
from .dragonfly_storage_fixture import DRAGONFLY_FIXTURE_SCOPE
from .freebsd_storage_fixture import FREEBSD_STORAGE_FIXTURE_BASE
from .linux_create_mismatch import CREATE_LAYOUTS, _field, _wait
from .linux_loop_identity import storage_source_record
from .linux_storage_fixture import STORAGE_FIXTURE_BASE
from lurker_lab.common.mount_paths import mount_root_metadata
from .netbsd_storage_fixture import NETBSD_FIXTURE_BASE, NETBSD_FIXTURE_SCOPE
from .openbsd_storage_fixture import OPENBSD_FIXTURE_BASE, OPENBSD_FIXTURE_SCOPE
from .x11_input_owner import DesktopInputUnavailable


class X11DesktopStorageInput:
    def __init__(self, owner, execution, claim, secret, *, timeout=60, append_only=False, system='Linux'):
        fixtures = {
            'Linux': (STORAGE_FIXTURE_BASE, 'installed-storage-fixture'),
            'FreeBSD': (FREEBSD_STORAGE_FIXTURE_BASE, 'installed-freebsd-storage-fixture'),
            'NetBSD': (NETBSD_FIXTURE_BASE, NETBSD_FIXTURE_SCOPE),
            'OpenBSD': (OPENBSD_FIXTURE_BASE, OPENBSD_FIXTURE_SCOPE),
            'DragonFly': (DRAGONFLY_FIXTURE_BASE, DRAGONFLY_FIXTURE_SCOPE),
        }
        if system not in fixtures:
            raise ValueError('desktop storage input requires a verified native X11 form')
        base, scope = fixtures[system]
        if (type(timeout) not in (int, float) or not 1 <= timeout <= 60 or type(secret) is not bytes
                or not 32 <= len(secret) <= 64 or any(value < 32 or value > 126 for value in secret)
                or not isinstance(claim, dict) or claim.get('scope') != scope
                or claim.get('lock', {}).get('uid') != os.getuid() or os.geteuid() != os.getuid() or os.getuid() == 0
                or not isinstance(claim.get('transaction'), str) or not re.fullmatch('[a-f0-9]{32}', claim['transaction'])
                or type(append_only) is not bool):
            raise ValueError('desktop storage input requires its original caller fixture and private credential')
        if append_only:
            valid_profile = claim.get('profile') is None if system == 'OpenBSD' else isinstance(claim.get('profile'), dict)
            if not isinstance(claim.get('source'), dict) or not valid_profile:
                raise ValueError('desktop append requires the bound CLI source and native profile')
        elif claim.get('source') is not None or claim.get('profile') is not None:
            raise ValueError('desktop creation requires an empty caller fixture')
        prefix = Path(base) / claim['transaction']
        expected = {'source_parent': str(prefix / 'source'), 'mountpoint': str(prefix / 'mnt'), 'image': str(prefix / 'source/image')}
        if any(claim.get(name) != value for name, value in expected.items()):
            raise ValueError('desktop storage input changed its original fixture paths')
        for name in ('source_parent', 'mountpoint'):
            path = Path(claim[name])
            info = path.lstat()
            expected_names = {'image'} if append_only and name == 'source_parent' else set()
            if expected_names and system == 'NetBSD':
                expected_names.add('image.cgdparams')
            if (str(path.resolve(strict=True)) != claim[name] or not stat.S_ISDIR(info.st_mode)
                    or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid() or info.st_gid != os.getgid()
                    or mount_root_metadata(info) != claim[name + '_identity']
                    or {entry.name for entry in path.iterdir()} != expected_names):
                raise ValueError('desktop storage input fixture leaf differs from its private original directory')
        if append_only:
            original = storage_source_record(Path(claim['image']).lstat())
            if (original != claim['source'] or original['mode'] != 0o100600 or original['links'] != 1
                    or original['uid'] != os.getuid() or original['gid'] != os.getgid() or original['bytes'] != 536870912):
                raise ValueError('desktop append source differs from the original private CLI file')
        paths = [(claim['source_parent'] + '/').encode('ascii'), claim['image'].encode('ascii'), claim['mountpoint'].encode('ascii')]
        if any(not 1 <= len(value) <= 4096 or any(char < 32 or char > 126 for char in value) for value in paths):
            raise ValueError('desktop storage input requires bounded printable fixture paths')
        self.owner, self.execution, self._secret = owner, execution, secret
        self.system = system
        self._location, self._image, self._mount = paths
        self.timeout, self.next_action, self.failed = timeout, 0, False
        self.actions = DesktopAppendExecActivity.PHASES if append_only else DesktopExecActivity.PHASES
        self.source_activated = False
        self.phases = []

    def _start(self, action):
        if self.failed or self._secret is None or self.next_action >= len(self.actions) or action != self.actions[self.next_action]:
            raise ValueError('desktop storage input cannot skip, repeat, or replace its original action')
        # A failure after any input must leave this action unavailable for replay.
        self.failed = True

    def _complete(self, action, before, after):
        self.phases.append({'phase': action, 'before': before, 'after': after, 'input_completed': True,
                            'native_storage_verified': False})
        self.next_action += 1
        self.failed = False
        return self.phases[-1].copy()

    def _manage(self, volumes, unlock=None):
        deadline, consecutive, previous = time.monotonic() + self.timeout, 0, None
        method = {'NetBSD': 'netbsd_manage_state', 'OpenBSD': 'openbsd_manage_state'}.get(self.system, 'linux_manage_state')
        observe = getattr(self.owner, method)
        while time.monotonic() < deadline:
            state = observe()
            matches = (state['light_palette'] is True and state['manage_selected'] is True
                       and state['volume_state'] in volumes and (unlock is None or state['unlock_state'] == unlock)
                       and state['lock_enabled'] == (state['volume_state'] == 'one-rw-expanded'))
            consecutive = consecutive + 1 if matches and state == previous else 1 if matches else 0
            if consecutive == 2:
                return state
            previous = state
            time.sleep(0.05)
        raise DesktopInputUnavailable('desktop-storage-controls-did-not-settle')

    def _scroll(self, direction):
        self.owner.dispatch({'action': 'scroll', 'direction': direction, 'count': 10, 'x': 1000, 'y': 610})

    def create(self):
        self._start('create')
        self.owner.dispatch({'action': 'key', 'key': 'create-view'})
        if self.system == 'FreeBSD':
            self._scroll('down')
        method, location_y, size_y, password_y, confirm_y, _ = CREATE_LAYOUTS[self.system]
        observe_create = getattr(self.owner, method)
        _wait(observe_create, 'empty', False, self.timeout)
        _field(self.owner, 600, location_y, self._location)
        _field(self.owner, 550, size_y, b'image')
        _field(self.owner, 900, size_y, b'0.5')
        _field(self.owner, 600, password_y, self._secret)
        _field(self.owner, 600, confirm_y, self._secret)
        before = _wait(observe_create, 'matches', True, self.timeout)
        self.execution.phase('create')
        self.owner.dispatch({'action': 'click', 'x': 1090, 'y': 788})
        after = _wait(observe_create, 'empty', False, self.timeout)
        return self._complete('create', before, after)

    def open(self, phase):
        action = 'open-' + phase
        self._start(action)
        if not self.source_activated:
            self.owner.dispatch({'action': 'key', 'key': 'manage-view'})
            if self.system == 'FreeBSD' and self.next_action > 0:
                # The two FreeBSD views share the scroll offset after a create.
                self._scroll('up')
            self._manage({'empty'}, 'unavailable')
            self.owner.dispatch({'action': 'click', 'x': 600, 'y': 530})
            self.source_activated = True
        if self.system == 'OpenBSD':
            self._scroll('down')
        self._manage({'empty'}, 'disabled')
        coordinates = {'NetBSD': (500, 602, 722, 788), 'OpenBSD': (422, 612, 725, 788)}
        image_y, secret_y, mount_y, unlock_y = coordinates.get(self.system, (492, 630, 744, 806))
        _field(self.owner, 600, image_y, self._image)
        _field(self.owner, 600, secret_y, self._secret)
        _field(self.owner, 600, mount_y, self._mount)
        before = self._manage({'empty'}, 'enabled')
        self.execution.phase(action)
        self.owner.dispatch({'action': 'click', 'x': 1070, 'y': unlock_y})
        if self.system == 'OpenBSD':
            self._scroll('up')
        after = self._manage({'one-rw-collapsed', 'one-rw-expanded'})
        return self._complete(action, before, after)

    def close(self, phase):
        action = 'close-' + phase
        self._start(action)
        before = self._manage({'one-rw-collapsed', 'one-rw-expanded'})
        if before['volume_state'] == 'one-rw-collapsed':
            self.owner.dispatch({'action': 'click', 'x': 600, 'y': 180})
        if self.system in {'NetBSD', 'OpenBSD'}:
            self._scroll('up')
        before = self._manage({'one-rw-expanded'})
        self.execution.phase(action)
        self.owner.dispatch({'action': 'click', 'x': 1070, 'y': 245})
        after = self._manage({'empty'}, 'unavailable' if self.system == 'OpenBSD' else 'disabled')
        return self._complete(action, before, after)

    def release_secret(self):
        self._secret = None
