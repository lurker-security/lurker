"""Run the frozen retirement helper against synthetic mounts, loops and references."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.linux.linux_plain_btrfs import administrator_plain_btrfs_source


class PlainNtfsRetirement(unittest.TestCase):
    def setUp(self):
        scope = {}
        source = administrator_plain_btrfs_source('ntfs', native_filesystem='ntfs-3g')
        exec(source.split('\ntry:\n os.umask', 1)[0], scope)
        self.operation = scope['plain_btrfs_operation']
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        transaction = '1' * 32
        owner = {'uid': 1000, 'boot': 'original-boot'}
        self.request = dict(schema=1, lock=owner, transaction=transaction, action='retire')
        prefix = root / 'plain-ntfs' / transaction
        self.journal = prefix / 'journal'
        self.journal.mkdir(parents=True)
        self.point = prefix / 'backing'
        self.point.mkdir(mode=0o700)
        self.image = self.journal / 'backing.img'
        self.image.write_bytes(b'original')
        image = scope['storage_source_record'](self.image.stat())
        self.claim = dict(lock=owner, transaction=transaction, image=str(self.image), source=image,
                          mountpoint=str(self.point), underlay=scope['mount_root_metadata'](self.point.stat()))
        self.loop = dict(loop='/dev/loop12', boot=owner['boot'], image=str(self.image), source=image,
                         device=image['device'], inode=image['inode'], autoclear=True, direct_io=False)
        self.row = dict(filesystem='fuseblk', source=self.loop['loop'], mountpoint=str(self.point))
        backing = dict(mount=self.row, loop=self.loop)
        self.ready = dict(schema=1, transaction=transaction, status='ready', backing=backing)
        (self.journal / 'claim.json').write_text(json.dumps(self.claim))
        (self.journal / 'mounted.json').write_text(json.dumps(self.ready))

        def unmount(journal, label, argv):
            self.assertEqual((journal, label, argv), (self.journal, 'unmount-ntfs', ['umount', str(self.point)]))
            self.row = None

        self.unmount = Mock(side_effect=unmount)
        self.probe = Mock(return_value=None)
        self.scan = Mock(return_value=dict(kernel_loops=0, process_references=0))
        self.guard = Mock(return_value=owner)
        scope.update(PLAIN_BASE=root / 'plain-btrfs', root_path=lambda path, *args: path,
                     root_directory=lambda path: path, guard_owner=self.guard,
                     plain_mount_row=lambda path: self.row, plain_backing_observation=Mock(return_value=backing),
                     plain_tool=lambda name: name, storage_native_command=self.unmount,
                     observe_linux_loop=self.probe, encrypted_control_unreferenced=self.scan)
        self.elapsed = 0.0
        self.enterContext(patch('time.monotonic', side_effect=lambda: self.elapsed))
        self.sleep = self.enterContext(patch('time.sleep', side_effect=self.advance))

    def advance(self, seconds):
        self.assertGreater(seconds, 0)
        self.assertLessEqual(seconds, 0.05)
        self.elapsed += seconds
        self.assertLessEqual(self.elapsed, 2)

    def retire(self, driver='ntfs-3g'):
        return self.operation(self.request, filesystem='ntfs', native_filesystem=driver)

    def assert_retained(self):
        self.assertTrue(self.image.exists())
        self.assertTrue(self.point.is_dir())
        self.assertFalse((self.journal / 'retired.json').exists())

    def test_delayed_release_scans_every_reference_before_removal(self):
        self.probe.side_effect = [self.loop, self.loop, None, None]
        result = self.retire()
        self.assertEqual(result['status'], 'retired')
        self.assertEqual(result['release'], self.scan.return_value)
        self.unmount.assert_called_once()
        self.assertEqual(self.sleep.call_count, 2)
        self.scan.assert_called_once_with(self.claim)
        for call in self.probe.call_args_list:
            self.assertEqual(call.args[0]['expected_image'], self.claim['source'])
            self.assertEqual(call.args[0]['loop'], self.loop['loop'])
            self.assertEqual(call.kwargs, dict(live_payload=True, allow_unbound=True))
        self.assertFalse(self.image.exists())
        self.assertFalse(self.point.exists())

    def test_persistent_original_loop_times_out_without_detaching(self):
        self.probe.return_value = self.loop
        with self.assertRaisesRegex(ValueError, 'remains attached'):
            self.retire()
        self.assertEqual(self.elapsed, 2)
        self.unmount.assert_called_once()
        self.scan.assert_not_called()
        self.assert_retained()

    def test_reused_loop_changed_flags_or_ambiguous_probe_stop_the_wait(self):
        for other in (self.loop | dict(inode=0), self.loop | dict(autoclear=False),
                      self.loop | dict(direct_io=True), OSError('unknown')):
            self.sleep.reset_mock()
            self.probe.side_effect = [self.loop, other]
            with self.assertRaises((ValueError, OSError)):
                self.retire()
            self.sleep.assert_called_once()
            self.scan.assert_not_called()
            self.assert_retained()
        self.unmount.assert_called_once()

    def test_other_loop_or_live_process_is_never_retried(self):
        for reference in ('another loop', 'open descriptor', 'mapped file'):
            self.scan.side_effect = ValueError(reference)
            with self.assertRaisesRegex(ValueError, reference):
                self.retire()
            self.sleep.assert_not_called()
            self.assert_retained()

    def test_reassociation_during_reference_scan_retains_the_image(self):
        self.probe.side_effect = [None, self.loop]
        with self.assertRaisesRegex(ValueError, 'reattached'):
            self.retire()
        self.scan.assert_called_once()
        self.sleep.assert_not_called()
        self.assert_retained()

    def test_replaced_image_after_scan_survives(self):
        def replace(claim):
            self.image.rename(self.image.with_suffix('.original'))
            self.image.write_bytes(b'replaced')

        self.scan.side_effect = replace
        with self.assertRaisesRegex(ValueError, 'original identity'):
            self.retire()
        self.assert_retained()
        self.assertEqual(self.image.read_bytes(), b'replaced')

    def test_replaced_or_nonempty_underlay_and_remount_stop_retirement(self):
        self.scan.side_effect = lambda claim: setattr(self, 'row', {'source': 'replaced'})
        with self.assertRaisesRegex(ValueError, 'native mount'):
            self.retire()
        self.assert_retained()
        self.row = None
        self.scan.side_effect = lambda claim: (self.point / 'unexpected').touch()
        with self.assertRaisesRegex(ValueError, 'empty underlay'):
            self.retire()
        self.assert_retained()
        (self.point / 'unexpected').unlink()

        def replace(claim):
            self.point.rename(self.point.with_name('original'))
            self.point.mkdir(mode=0o700)

        self.scan.side_effect = replace
        with self.assertRaisesRegex(ValueError, 'empty underlay'):
            self.retire()
        self.assert_retained()
        self.unmount.assert_called_once()

    def test_kernel_ntfs_does_not_wait_for_the_fuse_driver(self):
        self.row = None
        with self.assertRaisesRegex(ValueError, 'original driver'):
            self.retire('ntfs3')
        self.assert_retained()
        self.ready['backing']['mount']['filesystem'] = 'ntfs3'
        (self.journal / 'mounted.json').write_text(json.dumps(self.ready))
        self.assertEqual(self.retire('ntfs3')['status'], 'retired')
        self.probe.assert_not_called()
        self.scan.assert_called_once()

    def test_lost_machine_lock_before_removal_retains_the_image(self):
        self.guard.side_effect = [self.claim['lock'], ValueError('lost lock')]
        with self.assertRaisesRegex(ValueError, 'lost lock'):
            self.retire()
        self.scan.assert_called_once()
        self.assert_retained()

    def test_recovery_requires_exact_ntfs_3g_record_and_never_unmounts(self):
        self.request['action'] = 'resume-ntfs'
        with self.assertRaises(ValueError):
            self.retire()
        self.request['original'] = self.ready
        with self.assertRaises(ValueError):
            self.retire('ntfs3')
        with self.assertRaisesRegex(ValueError, 'current mount'):
            self.retire()
        self.row = None
        self.request['original'] = self.ready | dict(backing=dict(loop=self.loop))
        with self.assertRaisesRegex(ValueError, 'ready record'):
            self.retire()
        self.request['original'] = self.ready
        (self.journal / 'mounted.json').unlink()
        with self.assertRaisesRegex(ValueError, 'ready record'):
            self.retire()
        self.unmount.assert_not_called()
        self.scan.assert_not_called()
        self.probe.assert_not_called()
        self.assert_retained()

    def test_recovery_rechecks_release_and_replays_only_its_own_receipt(self):
        self.row = None
        self.request.update(action='resume-ntfs', original=self.ready)
        self.probe.side_effect = [self.loop, None, None]
        receipt = self.retire()
        self.assertEqual(receipt['status'], 'retired')
        self.assertEqual(self.retire(), receipt)
        self.request['original'] = self.ready | dict(schema=True)
        with self.assertRaisesRegex(ValueError, 'ready record'):
            self.retire()
        self.request['original'] = self.ready
        record = self.journal / 'retired.json'
        record.write_text(json.dumps(receipt | dict(release=dict(kernel_loops=1, process_references=0))))
        with self.assertRaisesRegex(ValueError, 'clean release'):
            self.retire()
        record.write_text(json.dumps(receipt))
        self.image.write_bytes(b'replacement')
        with self.assertRaisesRegex(ValueError, 'reappeared'):
            self.retire()
        self.assertEqual(self.image.read_bytes(), b'replacement')
        self.unmount.assert_not_called()
        self.sleep.assert_called_once()
        self.scan.assert_called_once()
