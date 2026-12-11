"""Fixed UI sequence controls; native storage acceptance belongs to its caller."""

import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.desktop_exec import DesktopExecActivity
from lurker_lab.suites.linux_loop_identity import storage_source_record
from lurker_lab.suites.mount_paths import mount_root_metadata
from lurker_lab.suites.x11_desktop_storage_input import X11DesktopStorageInput
from lurker_lab.suites.x11_input_owner import DesktopInputUnavailable


def create_state(confirmation, enabled=False):
    return {'light_palette': True, 'create_enabled': enabled, 'create_disabled': not enabled, 'confirmation': confirmation}


def manage_state(volume, unlock='unavailable'):
    return {'light_palette': True, 'manage_selected': True, 'volume_state': volume, 'unlock_state': unlock,
            'lock_enabled': volume == 'one-rw-expanded'}


class InputOwner:
    def __init__(self):
        self.requests = []
        self.create = [value for value in (create_state('empty'), create_state('matches', True), create_state('empty')) for _ in range(2)]
        states = []
        for phase in ('write', 'append', 'verify'):
            if phase == 'write':
                states.append(manage_state('empty'))
            states += [manage_state('empty', 'disabled'), manage_state('empty', 'enabled')]
            row = 'one-rw-collapsed' if phase == 'write' else 'one-rw-expanded'
            states += [manage_state(row), manage_state(row), manage_state('one-rw-expanded'), manage_state('empty', 'disabled')]
        self.manage = [value for value in states for _ in range(2)]

    def dispatch(self, request):
        self.requests.append(request.copy())

    def linux_create_state(self):
        return self.create.pop(0).copy()

    def freebsd_create_state(self):
        return self.create.pop(0).copy()

    def linux_manage_state(self):
        return self.manage.pop(0).copy()

    def netbsd_manage_state(self):
        return self.manage.pop(0).copy()


class DesktopStorageInputControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.prefix = self.base / ('1' * 32)
        self.prefix.mkdir()
        for name in ('source', 'mnt'):
            (self.prefix / name).mkdir(mode=0o700)
        self.claim = {'scope': 'installed-storage-fixture', 'lock': {'uid': os.getuid()}, 'transaction': '1' * 32,
                      'source': None, 'profile': None, 'image': str(self.prefix / 'source/image'),
                      'source_parent': str(self.prefix / 'source'), 'mountpoint': str(self.prefix / 'mnt'),
                      'source_parent_identity': mount_root_metadata((self.prefix / 'source').stat()),
                      'mountpoint_identity': mount_root_metadata((self.prefix / 'mnt').stat())}
        self.owner = InputOwner()
        self.executions = []
        self.execution = SimpleNamespace(phase=self.executions.append)
        self.secret = b'Private-desktop-storage-passphrase-31827'

    def flow(self, **changes):
        with patch('lurker_lab.suites.x11_desktop_storage_input.STORAGE_FIXTURE_BASE', str(self.base)):
            return X11DesktopStorageInput(self.owner, self.execution, self.claim, self.secret, timeout=0.1 + 1, **changes)

    def test_seven_actions_use_the_shipping_fields_and_only_expand_a_collapsed_owned_row(self):
        flow = self.flow()
        flow.create()
        for phase in ('write', 'append', 'verify'):
            flow.open(phase)
            flow.close(phase)
        self.assertEqual(self.executions, list(DesktopExecActivity.PHASES))
        self.assertEqual([value['phase'] for value in flow.phases], self.executions)
        self.assertTrue(all(value['native_storage_verified'] is False for value in flow.phases))
        clicks = [(request['x'], request['y']) for request in self.owner.requests if request['action'] == 'click']
        self.assertEqual(clicks.count((1090, 788)), 1)
        self.assertEqual(clicks.count((1070, 806)), 3)
        self.assertEqual(clicks.count((1070, 245)), 3)
        self.assertEqual(clicks.count((600, 180)), 1)
        self.assertEqual(clicks.count((600, 530)), 1)
        texts = [request['text'] for request in self.owner.requests if request['action'] == 'text']
        self.assertIn(b'0.5', texts)
        self.assertEqual(texts.count(self.secret), 5)
        self.assertFalse(any(text in json.dumps(flow.phases).encode() for text in texts))
        with self.assertRaises(ValueError):
            flow.create()

    def test_existing_source_entry_or_changed_leaf_identity_refuses_before_input(self):
        (self.prefix / 'source/original').write_bytes(b'preserve')
        with self.assertRaises(ValueError):
            self.flow()
        self.assertEqual(self.owner.requests, [])
        (self.prefix / 'source/original').unlink()
        self.claim['mountpoint_identity']['inode'] += 1
        with self.assertRaises(ValueError):
            self.flow()
        self.assertEqual(self.owner.requests, [])

    def test_freebsd_resets_the_scroll_offset_when_create_switches_to_manage(self):
        self.claim['scope'] = 'installed-freebsd-storage-fixture'
        with patch('lurker_lab.suites.x11_desktop_storage_input.FREEBSD_STORAGE_FIXTURE_BASE', str(self.base)):
            flow = self.flow(system='FreeBSD')
        flow.create()
        flow.open('write')
        scrolls = [request['direction'] for request in self.owner.requests if request['action'] == 'scroll']
        self.assertEqual(scrolls, ['down', 'up'])
        self.assertEqual(self.executions, ['create', 'open-write'])

    def test_append_opens_the_bound_cli_file_without_a_create_action(self):
        source = Path(self.claim['image'])
        with source.open('xb') as stream:
            stream.truncate(536870912)
        source.chmod(0o600)
        self.claim.update(source=storage_source_record(source.lstat()), profile={'format': 'luks2'})
        flow = self.flow(append_only=True)
        with self.assertRaises(ValueError):
            flow.create()
        self.assertEqual(self.owner.requests, [])
        flow.open('append')
        flow.close('append')
        with self.assertRaises(ValueError):
            flow.open('verify')
        self.assertEqual(self.executions, ['open-append', 'close-append'])
        self.assertFalse(any(request.get('key') == 'create-view' for request in self.owner.requests))
        source.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'original private CLI file'):
            self.flow(append_only=True)

    def test_netbsd_handoff_uses_the_passphrase_only_form_and_retains_the_sidecar(self):
        source = Path(self.claim['image'])
        with source.open('xb') as stream:
            stream.truncate(536870912)
        source.chmod(0o600)
        self.claim.update(scope='installed-netbsd-storage-fixture', source=storage_source_record(source.lstat()),
                          profile={'sidecar': {'size': 64}})
        with patch('lurker_lab.suites.x11_desktop_storage_input.NETBSD_FIXTURE_BASE', str(self.base)):
            with self.assertRaisesRegex(ValueError, 'private original directory'):
                self.flow(system='NetBSD', append_only=True)
            source.with_name('image.cgdparams').touch(mode=0o600)
            flow = self.flow(system='NetBSD', append_only=True)
        flow.open('append')
        self.assertEqual([(item['x'], item['y']) for item in self.owner.requests if item['action'] == 'click'],
                         [(600, 530), (600, 500), (600, 602), (600, 722), (1070, 788)])
        self.assertEqual(self.executions, ['open-append'])

    def test_missing_control_state_keeps_the_failed_action_unavailable_for_replay(self):
        flow = self.flow()
        self.owner.linux_create_state = lambda: create_state('empty')
        flow.timeout = 0.1
        with self.assertRaises(DesktopInputUnavailable):
            flow.create()
        original = self.owner.requests.copy()
        self.assertTrue(flow.failed)
        with self.assertRaises(ValueError):
            flow.create()
        self.assertEqual(self.owner.requests, original)
        self.assertEqual(self.executions, [])

    def test_wrong_first_action_and_released_secret_cannot_dispatch_input(self):
        flow = self.flow()
        with self.assertRaises(ValueError):
            flow.open('write')
        flow.release_secret()
        with self.assertRaises(ValueError):
            flow.create()
        self.assertIsNone(flow._secret)
        self.assertEqual(self.owner.requests, [])
