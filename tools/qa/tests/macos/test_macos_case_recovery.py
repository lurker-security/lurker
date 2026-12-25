"""Use an empty directory and a private file for Mac release checks."""

import os
from hashlib import sha256
from types import SimpleNamespace
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos import macos_case_recovery as recovery
from lurker_lab.suites.macos.macos_case_recovery import closed_image


class PreparationTests(unittest.TestCase):
    def test_no_release_until_installer_exit_and_absence_of_all_three_paths(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        txn = 'b'*32
        with (patch.object(recovery, 'guard_owner', return_value=root/'lab/active'),
              patch.object(recovery, 'trusted_path'),
              patch('subprocess.run', return_value=CompletedProcess([], 1, b'', b'')) as inspect):
            self.assertTrue(recovery.verify_unstarted({}, txn, 20))
            for parent in ('lab/macos-app-transactions', 'macos-app-inputs', 'macos-apps'):
                path = root / parent / txn
                path.parent.mkdir(parents=True)
                path.symlink_to(root/'absent')
                with self.assertRaisesRegex(ValueError, 'protected transaction'):
                    recovery.verify_unstarted({}, txn, 20)
                path.unlink()
            inspect.return_value = CompletedProcess([], 0, b'live', b'')
            with self.assertRaisesRegex(ValueError, 'confirmed exit'):
                recovery.verify_unstarted({}, txn, 20)

    def test_prepare_only_and_no_other_command_or_grant(self):
        key, plan = "macos/B05", "a"*64
        txn = sha256((plan + "/" + key).encode()).hexdigest()[:32]
        prefix = Path(recovery.case_path(key)).stem
        base = "evidence/" + prefix + "-"
        python = recovery.APPLE_FRAMEWORK + "3.9/bin/python3.9"
        evidence = {
            recovery.case_path(key): dict(status='FAIL', steps=[dict(id='initial-installation-restorable', status='FAIL')]),
            "host.json": dict(retained=[prefix, 'native-process-ownership']),
            base+'package-prepare-command.json': dict(argv=['/usr/bin/sudo', '-n', python, '-I', '-S', '-B', '-c', 'code'],
                status='completed', exit=1, retained=False, process=dict(pid=20)),
            base+'package-prepare-observation.json': dict(ready=False, uncertain=True),
            base+'retained-resources.json': dict(resources=[dict(kind='native-package-state', action='prepare',
                                                          transaction=txn, reason='protocol')])}
        target = SimpleNamespace(plan={'plan':[dict(host='macos', id='B05', key=key)]}, sha=plan, grants=[],
                                 bundle=SimpleNamespace(files=evidence, json=evidence.__getitem__),
                                 identity=SimpleNamespace(sudo='/usr/bin/sudo'))
        self.assertEqual(recovery.unstarted_preparation(target), (txn, python, 20))
        target.grants.append('active')
        with self.assertRaisesRegex(ValueError, 'unresolved'):
            recovery.unstarted_preparation(target)
        target.grants.clear()
        evidence[base+'package-install-command.json'] = {}
        with self.assertRaisesRegex(ValueError, 'unresolved'):
            recovery.unstarted_preparation(target)


class DetachedCaseTests(unittest.TestCase):
    def setUp(self):
        self.job = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.job / 'cases' / ('e'*64) / 'payload' / 'image.dmg'
        self.source.parent.mkdir(parents=True)
        self.mount = self.source.with_name('mnt')
        self.mount.mkdir(mode=0o700)
        self.source.touch(mode=0o600)
        self.run = self.enterContext(patch('subprocess.run', return_value=CompletedProcess([], 1, b'', b'')))

    def check(self):
        return closed_image(str(self.job), str(self.source), os.getuid(), '/usr/bin/sudo')

    def test_only_the_empty_preparation_can_release_the_option_case(self):
        self.source.unlink()
        self.mount.rename(self.mount.with_name('mount'))
        self.source = self.source.parent
        directory = self.source / 'source'
        directory.mkdir(mode=0o700)
        self.assertTrue(self.check())
        (directory / 'image').touch()
        with self.assertRaises(ValueError):
            self.check()
        (directory / 'image').unlink()
        directory.rmdir()
        directory.symlink_to(self.source / 'mount')
        with self.assertRaises(ValueError):
            self.check()
        self.run.assert_called_once()

    def test_original_file_has_no_references(self):
        self.assertTrue(self.check())
        self.assertEqual(self.run.call_args.args[0][-2:], ['+D', str(self.job)])
        self.run.return_value = CompletedProcess([], 0, b'open file', b'')
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_source_or_nonempty_mount_blocks_release(self):
        (self.mount/'data').touch()
        with self.assertRaises(ValueError):
            self.check()
        (self.mount/'data').unlink()
        (self.job/'copy').hardlink_to(self.source)
        with self.assertRaises(ValueError):
            self.check()
        self.run.assert_not_called()
