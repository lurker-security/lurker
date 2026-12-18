"""Fixed UI sequence controls; native storage acceptance belongs to its caller."""

import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.desktop.desktop_exec import DesktopExecActivity
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.desktop.x11_desktop_storage_input import X11DesktopStorageInput
from lurker_lab.suites.desktop.x11_input_owner import DesktopInputUnavailable


class InputOwner:
    def __init__(self):
        self.requests = []
        self.idle = True

    def dispatch(self, request):
        self.requests.append(request.copy())

    def checkpoint(self, *, expected_selection=None):
        if expected_selection is not None and self.requests[-1].get('key') != 'copy':
            raise DesktopInputUnavailable('selection-not-requested')
        return {'input_count': len(self.requests)}

    def children_idle(self):
        return self.idle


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

    def flow(self, *, simulate=True, **changes):
        with patch('lurker_lab.suites.desktop.x11_desktop_storage_input.STORAGE_FIXTURE_BASE', str(self.base)):
            flow = X11DesktopStorageInput(self.owner, self.execution, self.claim, self.secret, timeout=1, **changes)
        if simulate:
            flow._transition_ready = lambda action: True
        return flow

    def test_publication_and_mount_leaf_checks_are_independent_of_input_completion(self):
        flow = self.flow(simulate=False)
        path = Path(self.claim['image'])
        self.assertFalse(flow._transition_ready('create'))
        path.symlink_to('/dev/null')
        self.assertFalse(flow._transition_ready('create'))
        path.unlink()
        with path.open('xb') as stream:
            stream.truncate(536870912)
        path.chmod(0o600)
        self.assertTrue(flow._transition_ready('create'))
        self.assertFalse(flow._transition_ready('open-write'))
        self.assertTrue(flow._transition_ready('close-write'))
        (Path(self.claim['mountpoint']) / 'extra').touch()
        self.assertFalse(flow._transition_ready('close-write'))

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
        self.assertEqual(clicks.count((1004, 780)), 7)
        self.assertEqual(clicks.count((75, 246)), 3)
        self.assertEqual(clicks.count((75, 283)), 3)
        self.assertEqual(clicks.count((600, 297)), 3)
        self.assertEqual(sum(r.get('key') == 'escape' for r in self.owner.requests), 7)
        texts = [request['text'] for request in self.owner.requests if request['action'] == 'text']
        self.assertIn(b'512MiB', texts)
        self.assertEqual(texts.count(self.secret), 5)
        self.assertFalse(any(text in json.dumps(flow.phases).encode() for text in texts))
        with self.assertRaises(ValueError):
            flow.create()

    def test_luks_mount_rechecks_shifted_public_fields_before_entering_secret(self):
        for system in ('Linux', 'DragonFly'):
            with self.subTest(system=system):
                self.claim['scope'] = ('installed-storage-fixture' if system == 'Linux'
                                       else 'installed-dragonfly-storage-fixture')
                self.owner = InputOwner()
                with patch('lurker_lab.suites.desktop.x11_desktop_storage_input.DRAGONFLY_FIXTURE_BASE', str(self.base)):
                    flow = self.flow(system=system)
                flow.create()
                flow.open('write')
                clicks = [(r['x'], r['y']) for r in self.owner.requests if r['action'] == 'click']
                self.assertEqual(clicks, [
                    (600, 463), (600, 521), (602, 463), (602, 521), (600, 578), (600, 636), (1004, 780),
                    (75, 246), (600, 353), (600, 521), (602, 463), (602, 521), (600, 578), (1004, 780),
                ])

    def test_unverified_layout_stops_before_secret_or_submission(self):
        for action in ('create', 'open'):
            with self.subTest(action=action):
                self.owner = InputOwner()
                flow = self.flow()
                if action == 'open':
                    flow.create()
                    self.owner.requests.clear()
                self.executions.clear()
                checked = []

                def mismatch(*, expected_selection=None):
                    if expected_selection is not None:
                        checked.append(expected_selection)
                        if len(checked) == 2:
                            raise DesktopInputUnavailable('unverified-public-field')

                self.owner.checkpoint = mismatch
                with self.assertRaisesRegex(DesktopInputUnavailable, 'unverified-public-field'):
                    if action == 'create':
                        flow.create()
                    else:
                        flow.open('write')
                second = b'512MiB' if action == 'create' else self.claim['mountpoint'].encode('ascii')
                self.assertEqual(checked, [self.claim['image'].encode('ascii'), second])
                self.assertFalse(any(r.get('text') == self.secret or r.get('y') == 780 for r in self.owner.requests))
                self.assertEqual(self.executions, [])
                self.assertTrue(flow.failed)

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

    def test_freebsd_create_and_mount_fit_without_scrolling(self):
        self.claim['scope'] = 'installed-freebsd-storage-fixture'
        with patch('lurker_lab.suites.desktop.x11_desktop_storage_input.FREEBSD_STORAGE_FIXTURE_BASE', str(self.base)):
            flow = self.flow(system='FreeBSD')
        flow.create()
        flow.open('write')
        scrolls = [request['direction'] for request in self.owner.requests if request['action'] == 'scroll']
        self.assertEqual(scrolls, [])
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
        self.assertFalse(any(request.get('text') == b'512MiB' for request in self.owner.requests))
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
        with patch('lurker_lab.suites.desktop.x11_desktop_storage_input.NETBSD_FIXTURE_BASE', str(self.base)):
            with self.assertRaisesRegex(ValueError, 'private original directory'):
                self.flow(system='NetBSD', append_only=True)
            source.with_name('image.cgdparams').touch(mode=0o600)
            flow = self.flow(system='NetBSD', append_only=True)
        flow.open('append')
        self.assertEqual([(item['x'], item['y']) for item in self.owner.requests if item['action'] == 'click'],
                         [(75, 246), (600, 353), (600, 411), (600, 468), (1004, 780)])
        self.assertEqual(self.executions, ['open-append'])

    def test_pending_helper_keeps_the_failed_action_unavailable_for_replay(self):
        flow = self.flow()
        self.owner.idle = False
        flow.timeout = 0.1
        with self.assertRaises(DesktopInputUnavailable):
            flow.create()
        original = self.owner.requests.copy()
        self.assertTrue(flow.failed)
        with self.assertRaises(ValueError):
            flow.create()
        self.assertEqual(self.owner.requests, original)
        self.assertEqual(self.executions, ['create'])

    def test_wrong_first_action_and_released_secret_cannot_dispatch_input(self):
        flow = self.flow()
        with self.assertRaises(ValueError):
            flow.open('write')
        flow.release_secret()
        with self.assertRaises(ValueError):
            flow.create()
        self.assertIsNone(flow._secret)
        self.assertEqual(self.owner.requests, [])
