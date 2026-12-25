"""Verify OpenBSD R03 fault admission and archive evidence."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.openbsd import openbsd_worker_loss as worker
from lurker_lab.suites.openbsd.openbsd_preferences import openbsd_worker_loss_recipe


class OpenBSDWorkerLossProgramTests(unittest.TestCase):
    def test_recipe_and_generated_program(self):
        recipe = openbsd_worker_loss_recipe()
        self.assertEqual(recipe['key'], worker.R03_KEY)
        self.assertTrue({'fault-target-exited', 'fault-close-reported', 'fault-session-removed',
                         'verify-payload-verify-second-txt', 'cleanup-complete'}
                        <= {item['id'] for item in recipe['assertions']})
        compile(worker.administrator_worker_loss_source(), '<OpenBSD R03 administrator>', 'exec')


class OpenBSDWorkerLossTests(unittest.TestCase):
    def setUp(self):
        self.owner = {'uid': os.getuid(), 'token': 'a' * 32}
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        transaction = hashlib.sha256((self.owner['token'] + worker.R03_KEY).encode()).hexdigest()[:32]
        self.request = {'schema': 1, 'lock': self.owner, 'transaction': transaction, 'action': 'bind', 'binding': None}
        self.fixture = self.root / transaction
        self.journal = self.fixture / 'journal'
        self.journal.mkdir(parents=True, mode=0o700)
        self.vault = self.fixture / 'backing/data/vault'
        self.vault.mkdir(parents=True, mode=0o700)
        self.point = self.fixture / 'payload/mount'
        self.info = self.vault.stat()
        ready = {'transaction': transaction, 'status': 'ready',
                 'directory': {'path': str(self.vault.parent), 'device': self.info.st_dev},
                 'payload': {'path': str(self.point.parent)}}
        (self.journal / 'ready.json').write_text(json.dumps(ready))
        self.binding = {'name': 'session-80-333', 'worker': {'pid': 81, 'birth': '12:45'},
                        'monitor': {'pid': 80, 'birth': '12:44'}}
        self.read_session = self.use_patch('bound_worker_session', return_value=self.binding)
        self.use_patch('guard_owner', return_value=self.owner)
        self.use_patch('root_path', side_effect=lambda path, **flags: Path(path))
        self.use_patch('OPENBSD_PLAIN_FFS_BASE', value=str(self.root))
        self.use_patch('openbsd_preferences_paths', return_value=(self.vault, self.point))
        self.mount = {'fsid': 'abcdef1234567890', 'source': 'fusefs', 'filesystem': 'fuse',
                      'readonly': False, 'mountpoint': str(self.point),
                      'root': {'uid': self.owner['uid'], 'device': 5, 'inode': 7}}
        self.read_mount = self.use_patch('observe_openbsd_mount', return_value=self.mount)
        self.session = {'mounted_directory': {'device': 5, 'inode': 7}, 'mount_identity':
                        'openbsd-fsid:' + json.dumps({'fsid': list(bytes.fromhex(self.mount['fsid'])),
                                                       'source': 'fusefs', 'target': str(self.point), 'filesystem': 'fuse'})}
        self.use_patch('private_session_record', return_value=self.session)

    def use_patch(self, name, *, value=None, **options):
        change = patch.object(worker, name, value) if value is not None else patch.object(worker, name, **options)
        proxy = change.start()
        self.addCleanup(change.stop)
        return proxy

    def test_binding_identifies_only_the_original_mount(self):
        observed, _, _ = worker.openbsd_worker_loss_binding(self.request)
        self.assertEqual(observed, self.binding)
        self.assertEqual(self.read_session.call_args.args[1], 0)
        self.read_mount.return_value = self.mount | {'root': self.mount['root'] | {'inode': 999}}
        with self.assertRaisesRegex(ValueError, 'original live CryFS mount'):
            worker.openbsd_worker_loss_binding(self.request)

    def test_refuses_mismatched_transaction_before_observing_processes(self):
        with self.assertRaisesRegex(ValueError, 'assigned case transaction'):
            worker.openbsd_worker_loss_binding(self.request | {'transaction': 'b' * 32})
        self.read_session.assert_not_called()

    def test_interrupt_revalidates_root_monitor_and_login_worker_birth_and_parent(self):
        request = self.request | {'action': 'interrupt', 'binding': self.binding}
        snapshots = {
            80: {'pid': 80, 'ppid': 4, 'birth_sec': 12, 'birth_usec': 44,
                 'uid': 0, 'ruid': 0, 'svuid': 0, 'zombie': False},
            81: {'pid': 81, 'ppid': 80, 'birth_sec': 12, 'birth_usec': 45,
                 'uid': os.getuid(), 'ruid': os.getuid(), 'svuid': os.getuid(), 'zombie': False},
        }
        self.use_patch('openbsd_worker_loss_process_probe', return_value=Mock(side_effect=snapshots.__getitem__))

        def check_binding(pid, revalidate):
            if not revalidate():
                raise ValueError('process ownership changed')
            return 9

        signal = self.use_patch('observe_bsd_sigkill', side_effect=check_binding)
        self.assertEqual(worker.openbsd_worker_loss_action(request, '')['signal'], 9)
        self.assertEqual(signal.call_args.args[0], 81)
        for pid, change in ((81, {'svuid': 0}), (81, {'uid': 0}), (80, {'ruid': os.getuid()})):
            with patch.dict(snapshots[pid], change), self.assertRaisesRegex(ValueError, 'process ownership changed'):
                worker.openbsd_worker_loss_action(request, '')
        snapshots[81]['ppid'] = 19
        with self.assertRaisesRegex(ValueError, 'process ownership changed'):
            worker.openbsd_worker_loss_action(request, '')
        with self.assertRaisesRegex(ValueError, 'session or process identity changed'):
            worker.openbsd_worker_loss_action(request | {'binding': self.binding | {'name': 'session-80-334'}}, '')
