"""Check retained Linux reboot recovery with private records."""

from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.build_temporary import prepare_temporary
from lurker_lab.common.records import atomic_bytes, atomic_json
from lurker_lab.suites.linux import linux_reboot_recovery as recovery


class Recovery(unittest.TestCase):
    def setUp(self):
        self.job = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.keys = ['debian/B05', 'debian/V09', 'debian/E04', 'debian/V10/cryfs', 'debian/V10/cryptomator']
        self.owner = dict(token='a' * 32)
        self.original = SimpleNamespace(host_id='debian', boot='start')
        self.previous = SimpleNamespace(boot='next', record=lambda: dict(boot='next'))
        self.package = dict(product_commit='source', sha256='a' * 64, version='4', bytes=45)
        self.python = '/usr/bin/python3.14'
        self.transaction = sha256(b'plan/debian/B05').hexdigest()[:32]
        self.fixture = sha256((self.owner['token'] + self.keys[-1]).encode()).hexdigest()[:32]
        receipt = dict(status='PASS', cleanup='clean', artifact_sha256=self.package['sha256'])
        install = dict(id=self.transaction, lock=self.owner.copy(), restored=False)
        state = dict(package_transaction=install, candidate=self.package | {'files': ['cli']},
                     installed=dict(files=['cli'], sha256=self.package['sha256']), product_commit='source',
                     resources=[], retained=[], pending_cleanup=[])
        self.record = dict(
            schema=1, token=self.owner['token'], plan_sha256='plan', boot_ids=['start', 'next'],
            case_key=self.keys[-1], before=self.previous.record(), restoration=None,
            completed_keys=sorted(self.keys[:-2]) + [self.keys[-2]],
            outcomes={k: receipt.copy() for k in self.keys[:-1]}, state=state,
            case=dict(receipt, cleanup='unknown', steps=[dict(id='open-fixture-ready-for-reboot', status='PASS')]),
            request=dict(backing=dict(boot='next', status='ready', transaction=self.fixture)))

    def check(self, record):
        return recovery.checkpoint_inputs(record, self.keys, self.original, self.previous, self.owner,
                                          'plan', self.package, self.python)

    def test_exact_stop(self):
        root = self.job / 'launch' / 'debian'
        root.mkdir(parents=True)
        self.assertFalse(recovery.interrupted_reboot(self.job, 'debian'))
        for status, result, match in [('terminal', recovery.STOP, True), ('running', recovery.STOP, False),
                                      ('terminal', dict(recovery.STOP, lock_retained=False), False),
                                      ('terminal', dict(recovery.STOP, reason='other'), False)]:
            atomic_json(root / 'state.json', dict(status=status, result=result))
            self.assertIs(match, recovery.interrupted_reboot(self.job, 'debian'))

    def test_native_packages(self):
        self.assertEqual(self.check(self.record)[:2], (self.transaction, self.fixture))
        for host, kind in [('archlinux', 'arch'), ('gentoo', 'gentoo')]:
            self.original.host_id = host
            tx = self.record['state']['package_transaction']
            tx.update(kind=kind, python=self.python)
            self.assertEqual(self.check(self.record)[:2], (self.transaction, self.fixture))
            tx.update(python='/tmp/python')
            with self.assertRaises(ValueError):
                self.check(self.record)

    def test_changed_record(self):
        for path, value in [('boot_ids', ['start', 'other']), ('token', 'other'), ('plan_sha256', 'other'),
                            ('completed_keys', self.keys[:-1]), ('before.boot', 'other'), ('case_key', 'other'),
                            ('request.backing.transaction', 'other'), ('request.backing.boot', 'other'),
                            ('case.cleanup', 'retained'), ('state.resources', ['loop']), ('state.retained', ['test']),
                            ('state.pending_cleanup', ['storage']), ('state.package_transaction.lock.token', 'other'),
                            ('state.installed.sha256', 'other'), ('state.candidate.files', []),
                            ('outcomes.debian/V10/cryfs.cleanup', 'unknown'), ('outcomes.debian/B05.status', 'FAIL')]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                record = deepcopy(self.record)
                item = record
                *parents, key = path.split('.')
                for parent in parents:
                    item = item[parent]
                item[key] = value
                self.check(record)

    def test_login_cleanup_requires_original_files_and_backing_release(self):
        point = self.job / 'cases' / sha256(b'key').hexdigest() / 'payload/mount'
        point.mkdir(parents=True)
        secret = point.parents[1] / 'reboot-credential'
        atomic_bytes(secret, b'private')
        self.record['request'].update(underlay=recovery.mount_root_metadata(point.lstat()),
                                      underlay_fsid=os.statvfs(point).f_fsid,
                                      credential_sha256=sha256(secret.read_bytes()).hexdigest())
        checkpoint = self.job / 'stage.json'
        atomic_json(checkpoint, self.record)
        temp = prepare_temporary(str(self.job))
        atomic_json(self.job / 'temporary.json', temp)
        (self.job / 'evidence').mkdir()
        atomic_json(self.job / 'evidence/build-temporary.json', dict(schema=1, temporary=temp))
        request = dict(job=str(self.job), facts=str(self.job), key='key', stage='stage', action='checkpoint',
                       sha256=sha256(checkpoint.read_bytes()).hexdigest(), retired=False, temp_root=str(self.job))
        compile(recovery.login_program(), '<login>', 'exec')
        with patch.object(recovery, 'administrator_python', return_value=self.python):
            self.assertEqual(recovery.login_check(request)['checkpoint'], self.record)
        with self.assertRaises(ValueError):
            recovery.login_check(dict(request, action='cleanup'))
        request.update(action='cleanup', retired=True)
        with self.assertRaises(ValueError):
            recovery.login_check(dict(request, sha256='b' * 64))
        (point / 'unexpected').touch()
        with self.assertRaises(ValueError):
            recovery.login_check(request)
        (point / 'unexpected').unlink()
        atomic_bytes(secret, b'other')
        with self.assertRaises(ValueError):
            recovery.login_check(request)
        self.assertEqual(secret.read_bytes(), b'other')
        atomic_bytes(secret, b'private')
        self.assertEqual(recovery.login_check(request)['status'], 'removed')
        self.assertFalse(secret.exists())
        self.assertTrue(checkpoint.is_file())
        self.assertEqual(recovery.login_check(request)['status'], 'absent')
