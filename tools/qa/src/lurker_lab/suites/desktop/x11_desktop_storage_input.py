"""Fixed desktop storage UI actions; the caller verifies the native fixture and payload."""

import os
from pathlib import Path
import re
import stat
import time

from .desktop_exec import DesktopAppendExecActivity, DesktopExecActivity
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_FIXTURE_BASE
from lurker_lab.suites.dragonfly.dragonfly_storage_fixture import DRAGONFLY_FIXTURE_SCOPE
from lurker_lab.suites.freebsd.freebsd_storage_fixture import FREEBSD_STORAGE_FIXTURE_BASE
from lurker_lab.suites.linux.linux_create_mismatch import CREATE_LAYOUTS, _field
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_storage_fixture import STORAGE_FIXTURE_BASE
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.netbsd.netbsd_storage_fixture import NETBSD_FIXTURE_BASE, NETBSD_FIXTURE_SCOPE
from lurker_lab.suites.openbsd.openbsd_storage_fixture import OPENBSD_FIXTURE_BASE, OPENBSD_FIXTURE_SCOPE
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
        paths = [claim['image'].encode('ascii'), claim['mountpoint'].encode('ascii')]
        if any(not 1 <= len(value) <= 4096 or any(char < 32 or char > 126 for char in value) for value in paths):
            raise ValueError('desktop storage input requires bounded printable fixture paths')
        self.owner, self.execution, self._secret = owner, execution, secret
        self.system = system
        self._image, self._mount = paths
        self.timeout, self.next_action, self.failed = timeout, 0, False
        self.actions = DesktopAppendExecActivity.PHASES if append_only else DesktopExecActivity.PHASES
        self._source = Path(claim['image'])
        self._point = Path(claim['mountpoint'])
        self._original = claim['mountpoint_identity'].copy()
        self.phases = []

    def _start(self, action):
        if self.failed or self._secret is None or self.next_action >= len(self.actions) or action != self.actions[self.next_action]:
            raise ValueError('desktop storage input cannot skip, repeat, or replace its original action')
        # A failure after any input must leave this action unavailable for replay.
        self.failed = True
        self.owner.checkpoint()

    def _complete(self, action, before, after):
        self.phases.append({'phase': action, 'before': before, 'after': after, 'input_completed': True,
                            'native_storage_verified': False})
        self.next_action += 1
        self.failed = False
        return self.phases[-1].copy()

    def _transition_ready(self, action):
        if action == 'create':
            try:
                info = self._source.lstat()
            except FileNotFoundError:
                return False
            return (info.st_mode == 0o100600 and info.st_size == 536870912 and info.st_nlink == 1
                    and info.st_uid == os.getuid() and info.st_gid == os.getgid())
        info = self._point.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise DesktopInputUnavailable('desktop-mount-leaf-replaced')
        if action.startswith('open-'):
            return info.st_dev != self._original['device']
        return mount_root_metadata(info) == self._original and not any(self._point.iterdir())

    def _settle(self, action):
        # These checks only synchronize input. The caller still has to verify
        # the complete source chain, native volume list, payload and release.
        deadline = time.monotonic() + self.timeout
        previous = False
        while time.monotonic() < deadline:
            ready = self._transition_ready(action) and self.owner.children_idle()
            if ready and previous:
                return self.owner.checkpoint()
            previous = ready
            time.sleep(0.2)
        raise DesktopInputUnavailable('desktop-storage-transition-timeout')

    def _submit(self, action):
        before = self.owner.checkpoint()
        self.execution.phase(action)
        self.owner.dispatch({'action': 'click', 'x': 1004, 'y': 780})
        after = self._settle(action)
        self.owner.dispatch({'action': 'key', 'key': 'escape'})
        return self._complete(action, before, after)

    def _verify_public_fields(self, first, second):
        # Verify distinct public values after both edits. A stale selection
        # cannot confirm them both. Never copy a credential into the clipboard.
        for y, expected in (first, second):
            self.owner.dispatch({'action': 'click', 'x': 602, 'y': y})
            self.owner.dispatch({'action': 'key', 'key': 'select-all'})
            self.owner.dispatch({'action': 'key', 'key': 'copy'})
            self.owner.checkpoint(expected_selection=expected)

    def create(self):
        self._start('create')
        destination, size, password, confirm, _ = CREATE_LAYOUTS[self.system]
        _field(self.owner, 600, destination, self._image)
        _field(self.owner, 600, size, b'512MiB')
        if self.system in {'Linux', 'DragonFly'}:
            self._verify_public_fields((destination, self._image), (size, b'512MiB'))
        _field(self.owner, 600, password, self._secret)
        _field(self.owner, 600, confirm, self._secret)
        return self._submit('create')

    def open(self, phase):
        action = 'open-' + phase
        self._start(action)
        self.owner.dispatch({'action': 'click', 'x': 75, 'y': 246})
        # Automatic starts without mode choices. The first field moves
        # only after the application identifies the original LUKS file.
        _field(self.owner, 600, 353, self._image)
        if self.system in {'Linux', 'DragonFly'}:
            source, mount, password, _, _ = CREATE_LAYOUTS[self.system]
            # Allow the 140ms preview debounce within the existing deadline.
            # Require observed form contents before dispatching the secret.
            time.sleep(0.2)
            _field(self.owner, 600, mount, self._mount)
            self._verify_public_fields((source, self._image), (mount, self._mount))
        else:
            _field(self.owner, 600, 411, self._mount)
            password = 468
        _field(self.owner, 600, password, self._secret)
        return self._submit(action)

    def close(self, phase):
        action = 'close-' + phase
        self._start(action)
        self.owner.dispatch({'action': 'click', 'x': 75, 'y': 283})
        _field(self.owner, 600, 297, self._mount)
        return self._submit(action)

    def release_secret(self):
        self._secret = None
