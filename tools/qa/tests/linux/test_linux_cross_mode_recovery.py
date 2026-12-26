"""Use a private file and simulated mount records. Never invoke a volume command."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.linux.linux_cross_mode_recovery import login_failure, recovery_program


class CrossModeRecovery(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ))
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.job = root / 'job'
        self.payload = self.job / 'payload'
        self.target = self.payload / 'unprivileged'
        for directory in (self.job, self.payload, self.job / 'tmp', self.job / 'home',
                          self.target, self.payload / 'privileged'):
            directory.mkdir(mode=0o700)
        self.source = self.payload / 'volume.hc'
        self.source.touch(mode=0o600)
        with self.source.open('wb') as stream:
            stream.truncate(512 * 1024**2)
        self.key = self.payload / 'key.bin'
        self.key.write_bytes(b'-' * 32)
        self.key.chmod(0o600)
        self.session = root / 'userspace/volume-original/session.json'
        self.session.parent.parent.mkdir(mode=0o700)
        self.session.parent.mkdir(mode=0o700)
        self.session.touch(mode=0o600)
        self.fields = dict(source=str(self.source), source_device=self.source.stat().st_dev,
                           source_inode=self.source.stat().st_ino, owner_uid=os.getuid(), provider='veracrypt4',
                           mountpoint=str(self.target), filesystem_mount_id=7, raw_mount_id=8,
                           filesystem='ext4', readonly=False)
        self.session.write_text(json.dumps(self.fields))
        binary = Path('/usr/bin/true').resolve(strict=True)
        self.request = dict(job=str(self.job), uid=os.getuid(), sudo='unused', losetup='unused',
                            binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        self.active = [(self.target, (7, '0:1', 'fuse.lurker-fs', 'lurker-fs', ['rw'])),
                       (self.session.parent / 'raw/.veracrypt_aux_mnt1', (8, '0:2', 'fuse.veracrypt', 'veracrypt', ['rw']))]
        script = recovery_program()
        compile(script, 'recovery', 'exec')
        scope = {}
        exec(script.split('print(json.dumps(close_login(')[0], scope)
        scope.update(mounts=lambda: self.active, userspace_directory=lambda: self.session.parent.parent)
        self.close = scope['close_login']
        self.runner = scope['CrossMode']
        self.command = Mock(side_effect=self.release)
        scope['CrossMode'].run = self.command
        scope['CrossMode'].loop_records = Mock(return_value=[])

    def release(self, argv):
        self.assertEqual(argv, [self.request['binary'], 'close', '--method', 'veracrypt', str(self.target)])
        self.active[:] = [item for item in self.active if item[0] != self.target
                          and not item[0].is_relative_to(self.session.parent)]
        self.session.unlink()
        self.session.parent.rmdir()
        return Mock(returncode=0)

    def test_close_only_the_login_session(self):
        other = self.session.parent.with_name("volume-unrelated")
        other.mkdir(mode=0o700)
        record = other / "session.json"
        record.touch(mode=0o600)
        record.write_text(json.dumps(dict(self.fields, source="/foreign", source_inode=12345, mountpoint="/other")))
        mount = (other / "raw", (31, "0:9", "fuse.veracrypt", "veracrypt", ["rw"]))
        self.active.append(mount)
        self.assertTrue(self.close(self.request)['clean'])
        self.command.assert_called_once()
        self.assertTrue(record.is_file())
        self.assertEqual(self.active, [mount])
        self.assertFalse(self.payload.exists())

    def test_first_login_failure_accepts_only_the_login_command_observation(self):
        facts = {'fresh-veracrypt-file': True, 'login-user-open-and-write': False}
        steps = [('installed-artifact-match', 'PASS'), ('fresh-veracrypt-file', 'PASS'), ('login-user-open-and-write', 'FAIL')]
        record = dict(facts=facts, ownership={}, race={}, cleanup_allowed=False)
        failure = dict(mode='unprivileged', exit=1, error_terms=['Permission denied'])
        self.assertIsNone(login_failure(steps, record))
        self.assertIsNone(login_failure(steps, record | dict(failed_open=failure)))
        for change in (dict(exit=0), dict(mode='privileged'), dict(error_terms=['private'])):
            with self.assertRaises(ValueError):
                login_failure(steps, record | dict(failed_open=failure | change))

    def test_recovery_uses_the_third_payload_observation_after_partial_close(self):
        ref = [7, 8, self.source.stat().st_dev, self.source.stat().st_ino]
        modes = ['unprivileged', 'privileged', 'unprivileged']
        ids = [[3, 4, *ref[2:]], [5, ['mapper', 'loop', 'dev', ref[3]]], ref]
        history = {f'payload-{i}': dict(mode=m, identity=r) for i, (m, r) in enumerate(zip(modes, ids), 1)}
        facts = {'fresh-veracrypt-file': True, 'login-user-open-and-write': True,
                 'privileged-reopen-and-read': True, 'login-user-reopen-and-read': False}
        steps = [('installed-artifact-match', 'PASS')] + [(name, 'PASS' if ok else 'FAIL') for name, ok in facts.items()]
        record = dict(facts=facts, ownership=history, race={}, cleanup_allowed=False)
        with self.assertRaises(ValueError):
            login_failure(steps, record | dict(cleanup_allowed=True))
        self.active.pop(0)
        self.assertTrue(self.close(self.request | dict(reference=login_failure(steps, record)))['clean'])
        self.command.assert_called_once()
        self.assertFalse(self.payload.exists())

    def test_partial_close_releases_only_the_recorded_raw_mount(self):
        case = self.runner(self.request["binary"], "unused", "unused", self.payload, self.job / "tmp")
        case.claim = self.source.stat().st_dev, self.source.stat().st_ino
        case.failed_close = dict(mode="unprivileged", exit=1, identity=(7, 8, *case.claim))
        with self.assertRaises(ValueError):
            case.safe_fixture_cleanup()
        self.active.pop(0)
        for field, value in (("raw_mount_id", 1), ("owner_uid", -1), ("source_inode", 0),
                             ("filesystem_mount_id", 10), ("provider", "other"), ("readonly", True)):
            self.session.write_text(json.dumps(self.fields | {field: value}))
            with self.subTest(field=field), self.assertRaises(ValueError):
                case.safe_fixture_cleanup()
        self.command.assert_not_called()
        self.session.write_text(json.dumps(self.fields))
        self.assertTrue(case.safe_fixture_cleanup())
        self.assertEqual(case.failed_close["exit"], 1)
        self.assertTrue(case.failed_close["released"])
        self.command.assert_called_once()

    def test_changed_mount_owner_inode_or_filesystem_keeps_the_source(self):
        for field, value in (('raw_mount_id', 1), ('filesystem_mount_id', 9), ('source_inode', 0),
                             ('owner_uid', -1), ('filesystem', 'other'), ('readonly', True)):
            self.session.write_text(json.dumps(self.fields | {field: value}))
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.close(self.request)
        self.assertTrue(self.key.exists())
        self.command.assert_not_called()

    def test_extra_mount_or_private_file_prevents_close(self):
        self.active.append((self.job / 'extra', self.active[0][1]))
        with self.assertRaises(ValueError):
            self.close(self.request)
        self.active.pop()
        (self.payload / 'extra').touch()
        with self.assertRaises(ValueError):
            self.close(self.request)
        self.command.assert_not_called()

    def test_unconfirmed_release_preserves_the_files(self):
        self.command.side_effect = None
        self.command.return_value = Mock(returncode=0)
        with self.assertRaises(ValueError):
            self.close(self.request)
        self.assertTrue(self.source.is_file())
