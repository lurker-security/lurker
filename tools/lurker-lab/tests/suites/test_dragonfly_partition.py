"""Verify stock DragonFly GPT identifiers and their independent kernel geometry."""

import tempfile
import unittest
from pathlib import Path
import stat
from types import SimpleNamespace
from unittest.mock import patch

from lurker_lab.suites.dragonfly.dragonfly_partition import (dragonfly_disk_geometry, dragonfly_disk_output, dragonfly_disk_unit,
                                                   dragonfly_gpt_partition)
from lurker_lab.suites.dragonfly.dragonfly_partition_case import DragonFlyVeraCryptPartition
from lurker_lab.suites.dragonfly.dragonfly_partition_guard import (administrator_dragonfly_partition_source, dragonfly_open_device,
                                                        dragonfly_partition_use)
from lurker_lab.suites.dragonfly.dragonfly_plain_partition import (administrator_dragonfly_plain_partition_source,
                                                        dragonfly_plain_partition_operation)


DISK = '/dev/ad2'
DATA = '/dev/ad2s1'
IDENTITY = '0e3b9d94-1b91-4014-97e8-36ea76950ec4'
LENGTH = 1071627776
LAYOUT = f'''Disk {DISK}: 1024MB (2097152 512-byte sectors)
    Start  Sectors    Size  Index  Contents
        0        1    512B      -  PMBR
        1        1    512B      -  Primary GPT header
        2       32  16.0KB      -  Primary GPT table
       34     2014  1007KB      -  Unused
     2048  2093023  1022MB      1  GPT part - {IDENTITY}
  2095071     2048  1024KB      -  Unused
  2097119       32  16.0KB      -  Secondary GPT table
  2097151        1    512B      -  Secondary GPT header
'''
GEOMETRY = (f"{DATA}       blksize=512  offset=0x000000100000 size=0x00003fdfbe00 1021.98 MB "
            f"fstype='DragonFly HAMMER2' storage_uuid='{IDENTITY}'\n")


class DragonFlyPartitionTests(unittest.TestCase):
    def test_only_the_native_pstat_link_is_accepted_for_swapinfo(self):
        prefix = 'lurker_lab.suites.dragonfly.dragonfly_partition.'
        with (tempfile.TemporaryDirectory() as tmp,
              patch(prefix + 'root_path', side_effect=lambda path, **kw: Path(tmp) / Path(path).name),
              patch(prefix + 'subprocess.run', return_value=SimpleNamespace(returncode=0, stdout=b'ok', stderr=b'')) as run):
            swap, pstat = Path(tmp) / 'swapinfo', Path(tmp) / 'pstat'
            swap.touch()
            self.assertEqual(dragonfly_disk_output('/usr/sbin/swapinfo', '-k'), 'ok')
            pstat.hardlink_to(swap)
            self.assertEqual(dragonfly_disk_output('/usr/sbin/swapinfo', '-k'), 'ok')
            (Path(tmp) / 'other').hardlink_to(swap)
            with self.assertRaisesRegex(ValueError, 'unexpected executable'):
                dragonfly_disk_output('/usr/sbin/swapinfo', '-k')
            pstat.unlink()
            pstat.touch()
            with self.assertRaisesRegex(ValueError, 'unexpected executable'):
                dragonfly_disk_output('/usr/sbin/swapinfo', '-k')
            self.assertEqual(run.call_count, 2)

    def test_gpt_requires_one_assigned_extent_and_both_headers(self):
        self.assertEqual(dragonfly_gpt_partition(LAYOUT, DISK, 2097152, IDENTITY), (1048576, LENGTH, 1))
        for invalid in (LAYOUT.replace('Primary GPT header', 'Unused'),
                        LAYOUT.replace('Secondary GPT header', 'Unused'),
                        LAYOUT.replace('2093023', '2093024'),
                        LAYOUT.replace('1  GPT part', '0  GPT part'),
                        LAYOUT.replace('2048  1024KB      -  Unused', f'2048  1024KB      2  GPT part - {IDENTITY}')):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                dragonfly_gpt_partition(invalid, DISK, 2097152, IDENTITY)

    def test_kernel_geometry_requires_a_granted_uuid_and_normal_sector_size(self):
        whole = f'{DISK} blksize=512 offset=0x000000000000 size=0x000040000000 1024.00 MB\n'
        self.assertEqual(dragonfly_disk_geometry(whole, DISK), (0, 1073741824, None))
        self.assertEqual(dragonfly_disk_geometry(GEOMETRY, DATA, partition=True), (1048576, LENGTH, IDENTITY))
        for invalid in (GEOMETRY.replace('512', '4096', 1), GEOMETRY.replace('100000', '100001'),
                        GEOMETRY.replace('storage_uuid=', 'fstype='), GEOMETRY.rstrip() + ' reserved=8\n'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                dragonfly_disk_geometry(invalid, DATA, partition=True)

    def test_isolated_guard_checks_the_same_gpt_and_kernel_extent_on_a_vnode(self):
        scope = {}
        source = administrator_dragonfly_partition_source().rsplit('\ntry:\n', 1)[0]
        exec(compile(source, 'DragonFly GPT guard', 'exec'), scope)
        disk, part = '/dev/vn4', '/dev/vn4s1'
        output = {('/sbin/gpt', 'show', '-g', disk): LAYOUT.replace(DISK, disk),
                  ('/sbin/gpt', 'show', '-u', disk): LAYOUT.replace(DISK, disk).replace(IDENTITY, scope['HAMMER2_GPT_TYPE']),
                  ('/sbin/diskinfo', '-x', disk): f'{disk} blksize=512 offset=0x000000000000 size=0x000040000000 1024.00 MB\n',
                  ('/sbin/diskinfo', '-x', part): GEOMETRY.replace(DATA, part)}
        scope.update(dragonfly_disk_output=lambda *args: output[args],
                     dragonfly_device_node=lambda path: {'rdev': {disk: 0x1e110827, part: 0x1e120827}[path]})
        identify = scope['dragonfly_partition_identity']
        self.assertEqual(identify(disk, 1024**3, IDENTITY)['source'], part)
        output['/sbin/diskinfo', '-x', part] = GEOMETRY.replace(DATA, part).replace('100000', '200000')
        with self.assertRaisesRegex(ValueError, 'extent'):
            identify(disk, 1024**3, IDENTITY)

    def test_slice_and_whole_disk_share_a_unit_and_driver(self):
        whole = dragonfly_disk_unit(0x1e111917)
        self.assertEqual(dragonfly_disk_unit(0x1e121917), whole)
        self.assertNotEqual(dragonfly_disk_unit(0x1e121a17), whole)
        self.assertNotEqual(dragonfly_disk_unit(0x1e12191f), whole)

    def test_open_descriptor_is_matched_by_native_cookie(self):
        header = 'USER     CMD          PID   FD DEV                   INUM MODE   SZ|DV R/W\n'
        native = 'root     python3.12   884    3  25,504496151          321 020640  25,504496151:0  r\n'
        whole = dragonfly_disk_unit(0x1e111917)
        self.assertTrue(dragonfly_open_device(header + native, whole))
        self.assertTrue(dragonfly_open_device(header + native.replace('151:0', '151   :0'), whole))
        self.assertFalse(dragonfly_open_device(header + native.replace('25,', '26,'), whole))
        with self.assertRaises(ValueError):
            dragonfly_open_device(header + native.replace(':0', '-0'), whole)
        compile(administrator_dragonfly_partition_source(), 'DragonFly partition guard', 'exec')

    def test_plain_partition_admits_only_its_exact_writable_mount(self):
        target = '/var/db/lurker-lab/case/backing'
        partition = {'source': DATA, 'disk_node': {'rdev': 0x1e111917}}
        original = f'{DATA}@DATA {target} hammer2 rw 0 0\n'
        root = '/dev/ad0 / ufs rw 0 0\n'
        output = {('/sbin/mount', '-p'): root + original,
                  ('/usr/sbin/swapinfo', '-k'): 'Device 1K-blocks Used Avail Capacity Type\n',
                  ('/sbin/sysctl', '-n', 'kern.dumpdev'): '', ('/sbin/dmsetup', 'ls'): 'No devices found',
                  ('/usr/bin/fstat', '-n'): 'USER CMD PID FD DEV INUM MODE SZ|DV R/W\n'}
        def stat_device(path):
            return SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=0x1e121917 if str(path) == DATA else 0x1e121927)

        with (patch('lurker_lab.suites.dragonfly.dragonfly_partition_guard.dragonfly_disk_output', side_effect=lambda *argv: output[argv]),
              patch.object(Path, 'stat', autospec=True, side_effect=stat_device)):
            self.assertIsNone(dragonfly_partition_use(partition, mounted_at=target))
            with self.assertRaisesRegex(ValueError, 'mounted or used'):
                dragonfly_partition_use(partition)
            for changed in ('', original.replace(' rw ', ' ro '), original.replace('@DATA', '@BOOT')):
                output['/sbin/mount', '-p'] = root + changed
                with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, 'original writable'):
                    dragonfly_partition_use(partition, mounted_at=target)
            output['/sbin/mount', '-p'] = root + original + f'{DATA}@BOOT /other hammer2 rw 0 0\n'
            with self.assertRaisesRegex(ValueError, 'mounted or used'):
                dragonfly_partition_use(partition, mounted_at=target)

    def test_create_uses_the_admitted_partition_and_its_assigned_filesystem(self):
        lifecycle = object.__new__(DragonFlyVeraCryptPartition)
        lifecycle.source = Path(DATA)
        with patch.object(lifecycle, 'terminal') as terminal:
            lifecycle.create_source(b'private', None)
            terminal.assert_called_once_with('create', 'create', ['--cipher', 'aes', '--force', Path(DATA)], b'private')
            with self.assertRaises(ValueError):
                lifecycle.create_source(b'private', 'ufs1')
            lifecycle.dragonfly_filesystem = 'ufs1'
            lifecycle.create_source(b'private', 'ufs1')
            terminal.assert_called_with('create', 'create', ['--cipher', 'aes', '--filesystem', 'ufs1', '--force', Path(DATA)],
                                        b'private')

    def test_directory_partition_checks_idle_assignment_before_creating_its_fixture(self):
        module = 'lurker_lab.suites.dragonfly.dragonfly_plain_partition'
        request = {'schema': 1, 'transaction': '5' * 32, 'action': 'prepare', 'lock': {}, 'assignment': {}}
        with (patch(module + '.guard_owner', return_value={'host_id': 'dragonflybsd'}),
              patch(module + '.dragonfly_assigned_partition', return_value={'source': DATA}),
              patch(module + '.dragonfly_partition_use', side_effect=ValueError('assigned disk is busy')),
              patch(module + '.root_directory') as mutate):
            outcome = dragonfly_plain_partition_operation(request)
            self.assertEqual(outcome['status'], 'blocked')
            self.assertEqual(outcome['capability'], 'verified-idle-dragonfly-gpt-partition')
            mutate.assert_not_called()
        source = administrator_dragonfly_plain_partition_source()
        scope = {}
        exec(compile(source.rsplit('\ntry:\n', 1)[0], 'DragonFly plain partition worker', 'exec'), scope)
        self.assertEqual(scope['UUID'](IDENTITY).hex, IDENTITY.replace('-', ''))
        self.assertTrue(callable(scope['dragonfly_plain_partition_operation']))
