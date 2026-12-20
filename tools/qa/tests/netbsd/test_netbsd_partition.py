import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import ObserverError
from lurker_lab.suites.netbsd.netbsd_partition import assigned_partition, wedge_extent
from lurker_lab.suites.netbsd.netbsd_partition_case import NetBsdPartitionCase, netbsd_partition_case, netbsd_partition_recipe
from lurker_lab.suites.netbsd.netbsd_partition_fixture import administrator_wedge_source, wedge_fixture
from lurker_lab.suites.planning.qa_catalog import assigned_catalog
from lurker_lab.suites.planning.qualification_scope import storage_scope_keys
from lurker_lab.suites.worker import required_capabilities, required_tools


PARTITION = '480a1c02-d6db-11f1-8000-000000000000'
DISK = '480a1c00-d6db-11f1-8000-000000000000'
ASSIGNMENT = {'serial': 'qa-disk-1', 'transport': 'sata', 'bytes': 1073741824, 'partition_uuid': PARTITION}
GPT = (f'  1        1     Pri GPT header - {DISK}\n'
       f'4096  1048576  1  GPT part - {PARTITION}\n'
       f'2097151    1     Sec GPT header - {DISK}\n')
ATA = ('Model: QA fixture, Rev: 1, Serial #: qa-disk-1\nDevice type: ATA, fixed\n'
       'Capacity 1 GB, 2097152 sectors, 512 bytes/sector\nSerial ATA capabilities:\n')


class NetBsdPartitionControls(unittest.TestCase):
    def test_an_ffs_wedge_on_vnd_cannot_replace_the_assigned_ata_disk(self):
        # The CGD device path checks the parent that dkctl reports.
        listing = 'dk3 at vnd0: private\ndk3: 131072 blocks at 2048, type: ffs\n'
        with self.assertRaisesRegex(ValueError, 'ATA disk'):
            wedge_extent(listing, 'dk3')
        self.native['/sbin/sysctl', '-n', 'hw.disknames'] = 'ld0 ld1 dk0 dk1 dk2 vnd0 dk3\n'
        with self.assertRaisesRegex(ValueError, 'assigned serial'):
            assigned_partition(ASSIGNMENT)
        self.assertEqual(self.lookups, [('/sbin/sysctl', '-n', 'hw.disknames')])

    def test_package_worker_requires_the_paired_file_before_admitting_each_wedge(self):
        catalog, rows = assigned_catalog({'netbsd': {'devices': [ASSIGNMENT | {'kind': 'guest-disk'}]}}, {})
        self.enterContext(patch('platform.system', return_value='NetBSD'))
        self.enterContext(patch('os.getuid', return_value=1300))
        self.enterContext(patch('os.geteuid', return_value=1300))
        identity = Mock(system='NetBSD', sudo='/usr/pkg/bin/sudo', host_id='netbsd', uid=1300)
        for row in rows:
            if row['id'] == 'V01' and '/device/' in row['key']:
                recipe = catalog['recipes'][row['recipe_sha256']]
                case = Mock(recipe=recipe, planned=row, plan={'schema': 3})
                case.block.side_effect = RuntimeError('missing wedge')
                with self.subTest(key=row['key']):
                    with self.assertRaisesRegex(RuntimeError, 'missing wedge'):
                        netbsd_partition_case(case, None, identity, None, None, None, [])
                    case.recipe = recipe | {'requires': recipe['requires'][:1]}
                    with self.assertRaisesRegex(ValueError, 'recipe'):
                        netbsd_partition_case(case, None, identity, None, None, None, [])

    def test_cgd_files_stay_available_without_the_nine_device_cases(self):
        def keys(devices):
            _, rows = assigned_catalog({'netbsd': {'devices': devices}}, {})
            return {row['key'] for row in rows}

        files = keys([])
        self.assertTrue(any('/V01/' in key and '/file/' in key for key in files))
        self.assertFalse(any('/device/' in key for key in files))
        self.assertEqual(keys([ASSIGNMENT | {'kind': 'physical-sample'}]), files)
        assigned = keys([ASSIGNMENT | {'kind': 'guest-disk'}])
        wedges = {netbsd_partition_recipe()['key']}
        wedges.update(netbsd_partition_recipe('V01', filesystem=name)['key']
                      for name in ('ufs1', 'ufs2', 'ntfs', 'fat32', 'hammer2', 'ext4', 'exfat', 'zfs'))
        self.assertEqual({key for key in assigned if '/device/' in key}, wedges)
        self.assertTrue(files <= assigned)

    def test_create_and_each_open_refuse_a_replaced_or_active_wedge_before_invoking_the_cli(self):
        fixture = NetBsdPartitionCase.__new__(NetBsdPartitionCase)
        fixture.case = Mock()
        fixture.partition = {'source': '/dev/dk2', 'partition_uuid': PARTITION}
        fixture.mountpoint = '/fixture'
        for label in ('create', 'write', 'append', 'verify'):
            fixture.parameters = None if label == 'create' else {'inode': 45}
            closed = {'partition': fixture.partition, 'mountpoint': fixture.mountpoint,
                      'mapping': None, 'parameters': fixture.parameters}
            for change in ({'partition': fixture.partition | {'partition_uuid': DISK}}, {'mapping': {'unit': 'cgd0'}},
                           {'mountpoint': '/other'}, {'parameters': {'inode': 46}}):
                with self.subTest(label=label, change=change), self.assertRaises(ObserverError):
                    fixture.observe = Mock(return_value=closed | change)
                    fixture.terminal(label, [], [], b'')
                fixture.observe.assert_called_once_with('closed', label + '-before-command')
                fixture.case.private_terminal_operation.assert_not_called()

    def test_wedge_parent_can_be_opened_without_exposing_its_private_files(self):
        module = 'lurker_lab.suites.netbsd.netbsd_partition_fixture.'
        owner = {'uid': os.getuid()}
        partition = {'partition_uuid': PARTITION}
        request = {'schema': 1, 'action': 'prepare', 'lock': owner, 'transaction': 'a' * 32,
                   'assignment': ASSIGNMENT, 'partition': partition, 'parameters': None}
        with (
            tempfile.TemporaryDirectory() as base,
            patch(module + 'BASE', base), patch(module + 'root_directory'),
            patch(module + 'guard_owner', return_value=owner), patch(module + 'wedge_parameters', return_value=None),
            patch(module + 'assigned_partition', return_value=partition.copy()),
        ):
            mountpoint = Path(wedge_fixture(request)['mountpoint'])
            self.assertEqual(mountpoint.parent.stat().st_mode & 0o777, 0o755)
            self.assertEqual(mountpoint.stat().st_mode & 0o777, 0o700)
            self.assertEqual((mountpoint.parent / 'identity').stat().st_mode & 0o777, 0o600)

    def test_cleanup_requires_the_original_owner_partition_and_mount_directory(self):
        module = 'lurker_lab.suites.netbsd.netbsd_partition_fixture.'
        owner = {'uid': os.getuid(), 'token': '1' * 32}
        partition = {'partition_uuid': PARTITION, 'source': '/dev/dk2'}
        request = {'schema': 1, 'action': 'prepare', 'lock': owner, 'transaction': 'a' * 32,
                   'assignment': ASSIGNMENT, 'partition': partition, 'parameters': None}
        with (
            tempfile.TemporaryDirectory() as base,
            patch(module + 'BASE', base), patch(module + 'root_directory'),
            patch(module + 'root_path', side_effect=lambda path, *args, **kw: Path(path)),
            patch(module + 'guard_owner', side_effect=lambda value: value),
            patch(module + 'wedge_parameters', return_value=None),
            patch(module + 'assigned_partition', return_value=partition.copy()) as inspect,
        ):
            target = Path(wedge_fixture(request)['mountpoint'])
            retire = request | {'action': 'retire'}
            for change in ({'lock': owner | {'token': '2' * 32}}, {'assignment': ASSIGNMENT | {'serial': 'other'}}):
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'original owner'):
                    wedge_fixture(retire | change)
            replacement = partition | {'source': '/dev/dk4'}
            inspect.return_value = replacement.copy()
            with self.assertRaisesRegex(ValueError, 'original owner'):
                wedge_fixture(retire | {'partition': replacement})
            inspect.return_value = partition.copy()
            previous = target.with_name('previous')
            target.rename(previous)
            target.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, 'mount directory changed'):
                wedge_fixture(retire)
            target.rmdir()
            previous.rename(target)
            wedge_fixture(retire)
            self.assertFalse(target.exists())

    def test_retirement_verifies_the_disk_again_before_removing_a_recovery_record(self):
        module = 'lurker_lab.suites.netbsd.netbsd_partition_fixture.'
        owner = {'uid': os.getuid()}
        partition = {'partition_uuid': PARTITION, 'source': '/dev/dk2'}
        request = {'schema': 1, 'action': 'prepare', 'lock': owner, 'transaction': 'a' * 32,
                   'assignment': ASSIGNMENT, 'partition': partition, 'parameters': None}
        parameters = {'inode': 41}
        with (
            tempfile.TemporaryDirectory() as base,
            patch(module + 'BASE', base), patch(module + 'root_directory'),
            patch(module + 'root_path', side_effect=lambda path, *args, **kw: Path(path)),
            patch(module + 'guard_owner', return_value=owner),
            patch(module + 'wedge_parameters', return_value=None) as recovery,
            patch(module + 'assigned_partition', return_value=partition.copy()) as inspect,
        ):
            target = Path(wedge_fixture(request)['mountpoint'])
            recovery.return_value = (parameters, b'recovery')
            inspect.side_effect = [partition.copy(), partition | {'source': '/dev/dk4'}]
            with patch.object(Path, 'unlink') as unlink, self.assertRaisesRegex(ValueError, 'changed before retirement'):
                wedge_fixture(request | {'action': 'retire', 'parameters': parameters})
            unlink.assert_not_called()
            self.assertTrue(target.is_dir())
            self.assertEqual((target.parent / 'original.cgdparams').read_bytes(), b'recovery')

    def setUp(self):
        self.native = {
            ('/sbin/sysctl', '-n', 'hw.disknames'): 'ld0 dk0 dk1 wd0 dk2 dk3\n',
            ('/sbin/sysctl', '-n', 'kern.root_device'): 'dk1\n',
            ('/sbin/atactl', '/dev/rwd0d', 'identify'): ATA,
            ('/sbin/gpt', 'show', '-g', '/dev/rwd0d'): GPT,
            ('/sbin/dkctl', '/dev/rdk0', 'getwedgeinfo'): 'dk0 at ld0: EFI\ndk0: 128 blocks at 2048, type: msdos\n',
            ('/sbin/dkctl', '/dev/rdk1', 'getwedgeinfo'): 'dk1 at ld0: system\ndk1: 1024 blocks at 4096, type: ffs\n',
            ('/sbin/dkctl', '/dev/rdk2', 'getwedgeinfo'): 'dk2 at wd0: scratch\ndk2: 1048576 blocks at 4096, type: ffs\n',
            ('/sbin/dkctl', '/dev/rdk3', 'getwedgeinfo'): 'dk3 at wd0: sibling\ndk3: 4096 blocks at 1536000, type: ffs\n',
            ('/sbin/dkctl', '/dev/rdk2', 'getgeometry'): '/dev/rdk2: 536870912 bytes in 1048576 blocks of 512 bytes\n',
            ('/sbin/mount',): '/dev/dk1 on / type ffs (local)\n',
            ('/sbin/swapctl', '-s'): 'no swap devices configured\n',
            ('/sbin/cgdconfig', '-lv'): '',
            ('/usr/bin/fstat', '/dev/rwd0d', '/dev/dk2', '/dev/dk3', '/dev/rdk2', '/dev/rdk3'):
                'USER     CMD          PID  FD MOUNT INUM MODE SZ|DV R/W\n',
        }
        self.lookups = []
        scope = 'lurker_lab.suites.netbsd.netbsd_partition.'
        self.enterContext(patch(scope + 'platform.system', return_value='NetBSD'))
        self.enterContext(patch(scope + 'os.geteuid', return_value=0))
        self.enterContext(patch(scope + 'node_identity', side_effect=lambda path, **_: {'path': path}))
        self.enterContext(patch(scope + 'native_output', side_effect=self.read))

    def read(self, *argv):
        self.lookups.append(argv)
        return self.native[argv]

    def test_returns_only_the_serial_and_gpt_bound_native_wedge(self):
        partition = assigned_partition(ASSIGNMENT)
        self.assertEqual((partition['source'], partition['raw'], partition['disk']), ('/dev/dk2', '/dev/rdk2', '/dev/rwd0d'))
        self.assertEqual((partition['partition_uuid'], partition['offset_bytes'], partition['length_bytes']),
                         (PARTITION, 2097152, 536870912))
        self.assertEqual(self.lookups.count(('/sbin/gpt', 'show', '-g', '/dev/rwd0d')), 2)

    def test_wrong_gpt_extent_and_bad_secondary_header_refuse_before_use(self):
        key = ('/sbin/gpt', 'show', '-g', '/dev/rwd0d')
        sibling = '480a1c03-d6db-11f1-8000-000000000000'
        for text in (GPT.replace('4096 ', '4097 '), GPT.replace('Sec', 'Bad'), GPT + f'4096 1048576 2 GPT part - {PARTITION}\n',
                     GPT + f'2048 2049 2 GPT part - {sibling}\n', GPT + f'1536000 4096 1 GPT part - {sibling}\n',
                     GPT + '1536000 4096 2 GPT part - unknown\n'):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, 'one native FFS data wedge'):
                self.native[key] = text
                assigned_partition(ASSIGNMENT)

    def test_a_mounted_sibling_or_cgd_mapping_excludes_the_disk(self):
        root = self.native['/sbin/mount',]
        for row in ('/dev/dk3 on /scratch type ffs (local)\n',
                    '/dev/dk3@DATA on /scratch type hammer2 (local)\n',
                    '/dev/puffs on /scratch type puffs|/dev/dk3 (local)\n'):
            self.native['/sbin/mount',] = root + row
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, 'active'):
                assigned_partition(ASSIGNMENT)
        self.native['/sbin/mount',] = root
        self.native['/sbin/cgdconfig', '-lv'] = 'cgd0: aes-xts, 512 bits, backing disk: dk2\n'
        with self.assertRaisesRegex(ValueError, 'active'):
            assigned_partition(ASSIGNMENT)

    def test_only_the_assigned_writable_cgd_mount_can_hold_the_wedge(self):
        self.native['/sbin/cgdconfig', '-lv'] = 'cgd0: dk2 aes-xts \n'
        self.native['/sbin/mount',] += '/dev/cgd0d on /fixture type ffs (log, local)\n'
        self.assertEqual(assigned_partition(ASSIGNMENT, mounted_on='/fixture')['mapping']['path'], '/dev/cgd0d')
        with self.assertRaisesRegex(ValueError, 'no writable WAPBL mount'):
            assigned_partition(ASSIGNMENT, mounted_on='/different')
        original = self.native['/sbin/mount',]
        self.native['/sbin/mount',] += 'tmpfs on /fixture/data type tmpfs (local)\n'
        with self.assertRaisesRegex(ValueError, 'no writable WAPBL mount'):
            assigned_partition(ASSIGNMENT, mounted_on='/fixture')
        self.native['/sbin/mount',] = original
        self.native['/sbin/cgdconfig', '-lv'] += 'cgd1: dk3 aes-xts\n'
        with self.assertRaisesRegex(ValueError, 'active'):
            assigned_partition(ASSIGNMENT, mounted_on='/fixture')

    def test_disklabel_wedges_admit_the_exact_cgd_slice_and_native_driver(self):
        self.native['/sbin/cgdconfig', '-lv'] = 'cgd0: dk2 aes-xts \n'
        before = self.native['/sbin/mount',]
        for filesystem, driver in (('ntfs', 'puffs|perfuse|fuseblk'), ('fat32', 'msdos')):
            line = f'/dev/cgd0a on /fixture type {driver} (local)\n'
            with self.subTest(filesystem=filesystem):
                self.native['/sbin/mount',] = before + line
                mounted = assigned_partition(ASSIGNMENT, mounted_on='/fixture', filesystem=filesystem)
                self.assertEqual(mounted['mapping']['path'], '/dev/cgd0a')
                for change in (line.replace('cgd0a', 'cgd0d'), line + line.replace('/fixture', '/also').replace('cgd0a', 'cgd0b'),
                               line.replace('(local)', '(read-only, local)')):
                    self.native['/sbin/mount',] = before + change
                    with self.assertRaisesRegex(ValueError, 'no writable'):
                        assigned_partition(ASSIGNMENT, mounted_on='/fixture', filesystem=filesystem)

    def test_hammer2_checks_wedge_capacity_and_binds_the_data_mount_to_the_original_slice(self):
        with self.assertRaisesRegex(ValueError, 'at least 1025 MiB'):
            assigned_partition(ASSIGNMENT, filesystem='hammer2')

        blocks = 1032 * 2048
        self.native['/sbin/atactl', '/dev/rwd0d', 'identify'] = ATA.replace('2097152', '4194304')
        self.native['/sbin/gpt', 'show', '-g', '/dev/rwd0d'] = GPT.replace('1048576', str(blocks)).replace('2097151', '4194303')
        wedge = self.native['/sbin/dkctl', '/dev/rdk2', 'getwedgeinfo']
        self.native['/sbin/dkctl', '/dev/rdk2', 'getwedgeinfo'] = wedge.replace('1048576', str(blocks))
        self.native['/sbin/dkctl', '/dev/rdk2', 'getgeometry'] = f'/dev/rdk2: {blocks * 512} bytes in {blocks} blocks of 512 bytes\n'
        assignment = ASSIGNMENT | {'bytes': 2 * 1024**3}
        self.native['/sbin/cgdconfig', '-lv'] = 'cgd0: dk2 aes-xts \n'
        root = self.native['/sbin/mount',]
        row = '/dev/cgd0a@DATA on /fixture type hammer2 (local)\n'
        self.native['/sbin/mount',] = root + row
        mapping = assigned_partition(assignment, mounted_on='/fixture', filesystem='hammer2')['mapping']
        self.assertEqual((mapping['path'], mapping['mount']['source']), ('/dev/cgd0a', '/dev/cgd0a@DATA'))
        for wrong in (row.replace('@DATA', '@OTHER'), row.replace('(local)', '(read-only, local)'),
                      row + row.replace('a@DATA on /fixture', 'b@DATA on /other')):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'no writable HAMMER2'):
                self.native['/sbin/mount',] = root + wrong
                assigned_partition(assignment, mounted_on='/fixture', filesystem='hammer2')

    def test_refuse_wedges_bind_their_cgd_slice_from_the_puffs_filesystem_name(self):
        self.native['/sbin/cgdconfig', '-lv'] = 'cgd0: dk2 aes-xts \n'
        baseline = self.native['/sbin/mount',] + '/dev/puffs on /other type puffs|/dev/vnd0d (local)\n'
        row = '/dev/puffs on /fixture type puffs|/dev/cgd0a (local)\n'
        for filesystem in ('ext4', 'exfat'):
            self.native['/sbin/mount',] = baseline + row
            mapping = assigned_partition(ASSIGNMENT, mounted_on='/fixture', filesystem=filesystem)['mapping']
            self.assertEqual(mapping['path'], '/dev/cgd0a')
            self.assertEqual((mapping['mount']['source'], mapping['mount']['type']), ('/dev/puffs', 'puffs|/dev/cgd0a'))
            for wrong in (row.replace('cgd0a', 'cgd0b'), row.replace('(local)', '(read-only, local)'),
                          row + row.replace('/fixture', '/extra')):
                with self.subTest(filesystem=filesystem, wrong=wrong), self.assertRaisesRegex(ValueError, 'no writable'):
                    self.native['/sbin/mount',] = baseline + wrong
                    assigned_partition(ASSIGNMENT, mounted_on='/fixture', filesystem=filesystem)

    def test_zfs_wedge_requires_its_original_cgd_slice_and_mount(self):
        pool = 'lurker_42-1234-0'
        row = f'{pool} on /fixture type zfs (local)\n'
        baseline = self.native['/sbin/mount',]
        self.native['/sbin/cgdconfig', '-lv'] = 'cgd0: dk2 aes-xts \n'
        self.native['/sbin/mount',] = baseline + row
        link = Path('/var/run/lurker-run/0/bsd/zfs-' + pool) / 'device'
        with patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.netbsd_cgd_zfs_device',
                   return_value=(Path('/dev/cgd0a'), link)) as device:
            mapping = assigned_partition(ASSIGNMENT, mounted_on='/fixture', filesystem='zfs')['mapping']
            self.assertEqual((mapping['path'], mapping['mount']['source']), ('/dev/cgd0a', pool))
            device.return_value = (Path('/dev/cgd1a'), link)
            with self.assertRaisesRegex(ValueError, 'different CGD slice'):
                assigned_partition(ASSIGNMENT, mounted_on='/fixture', filesystem='zfs')
            device.return_value = (Path('/dev/cgd0a'), link)
            self.native['/sbin/mount',] += row.replace('/fixture', '/other')
            with self.assertRaisesRegex(ValueError, 'no writable ZFS'):
                assigned_partition(ASSIGNMENT, mounted_on='/fixture', filesystem='zfs')

    def test_administrator_fixture_rejects_an_unbound_native_request(self):
        program = administrator_wedge_source()
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program], input=b'{"source":"/dev/dk1"}',
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b'')
        self.assertIn('exact native request', json.loads(result.stdout)['refused'])

    def test_v01_adds_namespace_and_account_checks_to_the_original_gpt_wedge(self):
        native = netbsd_partition_recipe()
        lifecycle = netbsd_partition_recipe('V01')
        self.assertEqual(native['fixture'], lifecycle['fixture'])
        self.assertIn(lifecycle['key'], storage_scope_keys('netbsd'))
        native_steps = [step['id'] for step in native['assertions']]
        checks = [step['id'] for step in lifecycle['assertions']]
        self.assertEqual([step for step in checks if step in native_steps], native_steps)
        self.assertLess(checks.index('namespace-payload-protected-before'), checks.index('write-identity-before-close'))
        self.assertLess(checks.index('bsd-owner-access'), checks.index('bsd-unrelated-access-denied'))
        self.assertLess(checks.index('bsd-filesystem-features-recorded'), checks.index('verify-identity-before-close'))
        self.assertEqual(required_capabilities(lifecycle), set())
        self.assertEqual(required_tools(lifecycle), {'python', 'cc'})
        ffs1 = netbsd_partition_recipe('V01', filesystem='ufs1')
        self.assertIn(ffs1['key'], storage_scope_keys('netbsd'))
        self.assertEqual(ffs1['assertions'], lifecycle['assertions'])
        self.assertIn("filesystem='ufs1'", administrator_wedge_source('ufs1'))
        for filesystem in ('ntfs', 'fat32', 'hammer2', 'ext4', 'exfat', 'zfs'):
            recipe = netbsd_partition_recipe('V01', filesystem=filesystem)
            self.assertIn(recipe['key'], storage_scope_keys('netbsd'))
            self.assertEqual(recipe['parameters']['filesystem'], filesystem)
            steps = [step['id'] for step in recipe['assertions']]
            self.assertEqual('ntfs-prerequisites-ready' in steps, filesystem == 'ntfs')
            self.assertIn('verify-original-wedge-mounted', steps)
            self.assertIn(f"filesystem={filesystem!r}", administrator_wedge_source(filesystem))
            self.assertEqual(required_capabilities(recipe), {'host.netbsd-fuse'} if filesystem in {'ntfs', 'ext4', 'exfat'} else set())
        with self.assertRaises(ValueError):
            netbsd_partition_recipe(filesystem='ufs1')
