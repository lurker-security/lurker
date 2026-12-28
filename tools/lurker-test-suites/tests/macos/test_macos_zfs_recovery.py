"""Replay a timed-out Apple image create with inert process, ZFS and disk observations."""

from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.macos.macos_zfs_recovery import release_create, stopped_tree
from lurker_lab.suites.resources import directory_id


class StagedImage(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.work = root / 'cases' / ('c' * 64)
        payload = self.work / 'payload'
        self.stage = payload / '.lurker-3-444-0'
        self.image = self.stage / 'container.dmg'
        for path in (self.stage, self.stage / 'zfs-initialize', payload / 'plain', self.work / 'create'):
            path.mkdir(mode=0o700, parents=True)
        payload.chmod(0o700)
        self.image.write_bytes(b'staged image')
        self.image.chmod(0o600)
        self.terminal = dict(guardian=dict(pid=2), process=dict(pid=3), argv=['lurker'], log='log', deadline='deadline')
        for name, data in dict(observation=self.terminal, result=self.terminal, guardian=self.terminal['guardian'],
                               child=self.terminal['process'], intent=dict(argv=['lurker'], cwd=str(self.work),
                                                                          deadline='deadline')).items():
            atomic_json(self.work / 'create' / (name + '.json'), data)
        dev, ino = self.image.stat().st_dev, self.image.stat().st_ino
        self.journal = root / 'runtime' / f'session-{dev}-{ino}'
        self.journal.mkdir(mode=0o700, parents=True)
        self.journal.parent.chmod(0o700)
        (self.journal.parent / 'lock').touch(mode=0o600)
        self.session = dict(apple=True, source=str(self.image), image=str(self.image), source_dev=dev, image_dev=dev,
                            source_ino=ino, image_ino=ino, kind='Zfs', native_device='/dev/disk9', pid=0, process_start='',
                            mountpoint=str(self.stage / 'zfs-initialize'), auxiliary_mount='', mount_identity=None,
                            mount_dev=None, zfs_pool=None, readonly=False, guardian=None)
        atomic_json(self.journal / 'session.json', self.session)
        self.request = dict(grant=dict(sha256='a' * 64), image=str(self.image), device='/dev/disk9', terminal=self.terminal,
                            programs={name: ['/usr/local/zfs/bin/' + name, 'sha'] for name in ('zpool', 'zdb')},
                            before=dict(schema=1, valid=True, disks=['prior'], images=['prior']),
                            attached=dict(schema=1, valid=True, disks=['original'], images=['original']),
                            mounts=['root on /'], sudo='sudo')
        grant = dict(trees=dict(payload=directory_id(payload)))
        self.enterContext(patch('lurker_lab.suites.resources.retained_grant', return_value=(self.work, grant)))
        self.enterContext(patch('lurker_lab.suites.macos.macos_guardian_evidence.registry_path', return_value=self.journal.parent))
        self.enterContext(patch('lurker_lab.common.recipes.pkg_inputs.administrator_file', side_effect=lambda *args: args))
        self.processes = b'1 launchd\n'
        self.pools = b''
        self.labels = b''.join(f'failed to unpack label {i}\n'.encode() for i in range(4))
        self.detaches = []
        self.identity = 'original'
        self.enterContext(patch('lurker_lab.common.formats.macos_images.image_inventory', side_effect=lambda _: [self.identity]))
        self.enterContext(patch('lurker_lab.suites.macos.macos_state.disk_inventory', side_effect=lambda _: [self.identity]))
        self.enterContext(patch('subprocess.run', side_effect=self.native))

    def native(self, argv, **options):
        program = Path(argv[3] if argv[0] == 'sudo' and argv[2] == '--' else
                       argv[2] if argv[0] == 'sudo' else argv[0]).name
        if program == 'hdiutil' and argv[1] == 'detach':
            self.detaches.append(argv)
            self.identity = 'prior'
        code, result = {'ps': (0, self.processes), 'hdiutil': (0, b''), 'diskutil': (0, b''), 'zpool': (0, self.pools),
                        'zdb': (2, self.labels), 'lsof': (1, b''), 'mount': (0, b'root on /\n')}[program]
        return CompletedProcess(argv, code, result, b'')

    def test_one_ordinary_detach_and_recheck_proof(self):
        for _ in range(2):
            self.assertEqual(release_create(self.request), dict(detached=True, device='/dev/disk9'))
        self.assertEqual(self.detaches, [['/usr/bin/hdiutil', 'detach', '/dev/disk9']])
        self.assertFalse(self.journal.exists())
        self.assertTrue(self.image.exists())

    def test_lost_detach_reply_rechecks_absence_without_repeating_detach(self):
        native = self.native

        def lost_reply(argv, **options):
            result = native(argv, **options)
            if 'detach' in argv:
                raise TimeoutError
            return result

        with patch('subprocess.run', side_effect=lost_reply), self.assertRaises(TimeoutError):
            release_create(self.request)
        self.assertTrue(self.journal.exists())
        self.assertTrue(release_create(self.request)['detached'])
        self.assertEqual(len(self.detaches), 1)

    def test_live_privileged_tree_or_incomplete_inventory_prevents_detach(self):
        for process in ('4 zpool', '5 sudo', '6 /usr/sbin/diskutil', '2 python', '3 lurker'):
            self.processes = b'1 launchd\n' + process.encode()
            self.assertEqual(release_create(self.request), dict(held='process'))
        with self.assertRaises(ValueError):
            stopped_tree('5 process', self.terminal)
        self.assertEqual(self.detaches, [])
        self.assertTrue(self.journal.exists())

    def test_changed_attachment_pool_or_journal_cannot_authorize_detach(self):
        for key, value in [('identity', 'other'), ('pools', b'newpool\t123\n'), ('labels', b'LABEL 1\n')]:
            with patch.object(self, key, value):
                self.assertIn('held', release_create(self.request))
        for change in (dict(image_ino=0), dict(native_device='/dev/disk0'), dict(zfs_pool={'guid': '13'})):
            atomic_json(self.journal / 'session.json', self.session | change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                release_create(self.request)
        self.assertEqual(self.detaches, [])
        self.assertTrue(self.journal.exists())
