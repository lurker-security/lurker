"""FreeBSD fixture ownership, phase order, uncertainty, and retirement controls."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from lurker_lab.suites.freebsd import freebsd_storage_fixture as control


class FreeBSDFixtureControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve() / 'fixtures'
        self.owner = {'uid': os.getuid(), 'token': uuid.uuid4().hex}
        self.request = {'schema': 1, 'lock': self.owner, 'transaction': uuid.uuid4().hex, 'action': 'prepare'}
        self.enterContext(patch.object(control, 'FREEBSD_STORAGE_FIXTURE_BASE', str(self.base)))
        self.enterContext(patch('platform.system', return_value='FreeBSD'))
        self.guard = self.enterContext(patch.object(control, 'guard_owner', side_effect=lambda owner: owner))
        self.enterContext(patch.object(control, 'root_path', side_effect=lambda path, *args: Path(path)))
        def directory(path, mode=0o700):
            path = Path(path)
            if not path.exists():
                path.mkdir(mode=mode, parents=True)
                path.chmod(mode)
            return path
        self.enterContext(patch.object(control, 'root_directory', side_effect=directory))
        self.enterContext(patch.object(control, 'save_record', side_effect=lambda path, value: Path(path).write_text(json.dumps(value))))
        self.directories = self.enterContext(patch.object(control, 'freebsd_fixture_directories'))
        self.source = self.enterContext(patch.object(control, 'freebsd_fixture_source'))
        self.release = self.enterContext(patch.object(control, 'freebsd_storage_unreferenced',
                                                  return_value={'kernel_mds': 0, 'process_references': 0}))
        def query(journal, label, argv, **kwargs):
            self.assertEqual(argv, ['/usr/bin/fstat', '-m', str(self.base / self.request['transaction'] / 'source'),
                                     str(self.base / self.request['transaction'] / 'mnt')])
            root = journal / label
            root.mkdir()
            stdout, stderr = root / 'stdout', root / 'stderr'
            stdout.write_bytes(b'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n')
            stderr.write_bytes(b'')
            return {'exit': 0, 'stdout': {'path': str(stdout)}, 'stderr': {'path': str(stderr)}}
        self.query = self.enterContext(patch.object(control, 'native_query', side_effect=query))

    def action(self, action, **extra):
        return control.freebsd_fixture_operation(self.request | {'action': action} | extra)

    def bind(self):
        claim = self.action('prepare')['claim']
        Path(claim['image']).write_bytes(b'fixture bytes only; not a product image')
        source = {'device': 1, 'inode': 2}
        profile = {'format': 'geli', 'iterations': 600000}
        self.source.return_value = source, profile
        return self.action('bind-source')['claim']

    def chain(self, claim):
        return {'source': claim['source'], 'profile': claim['profile'], 'ufs2': {'filesystem_id': 'original'},
                'md': {'path': '/dev/md98765432'}, 'geli': {'path': '/dev/md98765432.eli'},
                'mount': {'source': '/dev/md98765432.eli'}}

    def test_prepare_and_empty_retirement_own_only_private_leaves_and_keep_journals(self):
        value = self.action('prepare')
        self.assertEqual((value['state']['status'], value['state']['sequence'], value['state']['pending_action']),
                         ('prepared', 1, None))
        for name in ('source_parent', 'mountpoint'):
            info = Path(value['claim'][name]).stat()
            self.assertEqual((info.st_uid, info.st_mode & 0o777), (os.getuid(), 0o700))
        self.assertFalse(Path(value['claim']['image']).exists())
        self.assertEqual(self.action('retire')['state']['status'], 'retired')
        self.assertFalse(Path(value['claim']['source_parent']).exists())
        self.assertTrue((self.base / self.request['transaction'] / 'journal/claim.json').is_file())
        self.query.assert_called_once()
        self.release.assert_not_called()

    def test_existing_preparation_and_unbound_files_are_preserved(self):
        claim = self.action('prepare')['claim']
        image = Path(claim['image'])
        image.write_bytes(b'preserve')
        with self.assertRaises(ValueError): self.action('prepare')
        with self.assertRaises(ValueError): self.action('retire')
        self.assertEqual(image.read_bytes(), b'preserve')
        self.assertEqual(self.action('inspect')['state']['pending_action'], 'retire')
        self.release.assert_not_called()

    def test_configured_close_fixture_has_a_protected_source_and_its_own_policy(self):
        def action(name):
            return control.freebsd_fixture_operation(self.request | {'action': name}, configured_close=True)

        claim = action('prepare')['claim']
        self.assertIs(claim['configured_close'], True)
        source = Path(claim['source_parent'])
        self.assertEqual(source.stat().st_mode & 0o777, 0o755)
        self.assertEqual(Path(claim['mountpoint']).stat().st_mode & 0o777, 0o700)
        with self.assertRaises(ValueError):
            self.action('inspect')
        self.assertEqual(action('inspect')['claim'], claim)
        self.assertEqual(action('retire')['state']['status'], 'retired')

    def test_bind_cannot_repeat_and_closed_verification_rechecks_native_references(self):
        claim = self.bind()
        self.release.reset_mock()
        with self.assertRaises(ValueError): self.action('bind-source')
        observed = self.action('verify-closed')
        self.assertEqual((observed['state']['status'], observed['state']['next_phase']), ('closed', 0))
        self.assertEqual(self.release.call_args.args[0], claim)
        self.assertEqual(self.action('retire')['state']['status'], 'retired')
        self.assertFalse(Path(claim['image']).exists())

    def test_profile_only_fixture_binds_filesystem_and_refuses_mount_observations(self):
        profile = {'profile_filesystem': 'xfs'}
        claim = self.action('prepare', **profile)['claim']
        self.assertEqual(claim['profile_filesystem'], 'xfs')
        Path(claim['image']).write_bytes(b'fixture bytes only; not a product image')
        self.source.return_value = {'device': 1, 'inode': 2}, {'format': 'geli', 'sector_bytes': 512}
        bound = self.action('bind-source', **profile)
        self.assertEqual(bound['state']['status'], 'closed')
        self.assertEqual(bound['claim']['profile']['sector_bytes'], 512)
        for extra in ({}, {'profile_filesystem': 'btrfs'}, {'profile_filesystem': None}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.action('inspect', **extra)
        with self.assertRaises(ValueError):
            self.action('observe-open-write', **profile, expected_mount={'source': '/dev/md1.eli'})
        self.assertEqual(self.action('retire', **profile)['state']['status'], 'retired')

    def test_original_three_phases_are_ordered_and_caller_mount_is_forwarded(self):
        claim = self.bind()
        chain = self.chain(claim)
        with patch.object(control, 'observe_freebsd_storage', return_value=chain) as observe:
            for index, phase in enumerate(('write', 'append', 'verify')):
                with self.assertRaises(ValueError): self.action('observe-close-' + phase)
                opened = self.action('observe-open-' + phase, expected_mount=chain['mount'])
                self.assertEqual(opened['state']['current_chain'], chain)
                self.assertEqual(observe.call_args.args[0]['expected_mount'], chain['mount'])
                with self.assertRaises(ValueError): self.action('retire')
                with self.assertRaises(ValueError): self.action('observe-open-' + phase, expected_mount=chain['mount'])
                closed = self.action('observe-close-' + phase)
                self.assertEqual((closed['state']['status'], closed['state']['next_phase']), ('closed', index + 1))
            with self.assertRaises(ValueError): self.action('observe-open-write', expected_mount=chain['mount'])
        self.assertEqual(self.action('retire')['state']['status'], 'retired')

    def test_mounted_keyfile_fixture_forwards_only_its_bound_credential_policy(self):
        policy = {'profile_credential': 'keyfile'}
        claim = self.action('prepare', **policy)['claim']
        Path(claim['image']).write_bytes(b'fixture bytes only; not a product image')
        self.source.return_value = {'device': 1, 'inode': 2}, {'format': 'geli', 'iterations': -1}
        claim = self.action('bind-source', **policy)['claim']
        chain = self.chain(claim)
        with patch.object(control, 'observe_freebsd_storage', return_value=chain) as observe:
            with self.assertRaises(ValueError):
                self.action('observe-open-write', expected_mount=chain['mount'])
            self.action('observe-open-write', expected_mount=chain['mount'], **policy)
            self.assertEqual(observe.call_args.kwargs, {'credential': 'keyfile', 'filesystem': 'ufs2'})
        self.action('observe-close-write', **policy)
        self.assertEqual(self.action('retire', **policy)['state']['status'], 'retired')

    def test_ufs1_fixture_cannot_switch_filesystems_after_its_first_open(self):
        def action(name, **fields):
            return control.freebsd_fixture_operation(self.request | {'action': name} | fields, filesystem='ufs1')

        claim = action('prepare')['claim']
        self.assertEqual(claim['filesystem'], 'ufs1')
        Path(claim['image']).write_bytes(b'inert')
        self.source.return_value = {'device': 1, 'inode': 2}, {'format': 'geli', 'iterations': 600000}
        claim = action('bind-source')['claim']
        chain = self.chain(claim)
        chain['ufs1'] = chain.pop('ufs2')
        with patch.object(control, 'observe_freebsd_storage', return_value=chain) as observe:
            with self.assertRaises(ValueError):
                self.action('observe-open-write', expected_mount=chain['mount'])
            action('observe-open-write', expected_mount=chain['mount'])
            self.assertEqual(observe.call_args.kwargs, {'credential': 'passphrase', 'filesystem': 'ufs1'})
            action('observe-close-write')
            observe.return_value = chain | {'ufs1': {'filesystem_id': 'different'}}
            with self.assertRaisesRegex(ValueError, 'reopen changed the original filesystem'):
                action('observe-open-append', expected_mount=chain['mount'])

    def test_failed_reference_observation_retains_pending_action_and_original_source(self):
        claim = self.bind()
        self.release.side_effect = ValueError('original native observer did not prove release')
        with self.assertRaises(ValueError): self.action('verify-closed')
        state = self.action('inspect')['state']
        self.assertEqual((state['status'], state['pending_action']), ('closed', 'verify-closed'))
        self.release.reset_mock()
        for action in ('verify-closed', 'retire'):
            with self.assertRaises(ValueError): self.action(action)
        self.release.assert_not_called()
        self.assertTrue(Path(claim['image']).exists())

    def test_changed_filesystem_on_reopen_is_retained_without_a_new_phase(self):
        claim = self.bind()
        chain = self.chain(claim)
        with patch.object(control, 'observe_freebsd_storage', return_value=chain) as observe:
            self.action('observe-open-write', expected_mount=chain['mount'])
            self.action('observe-close-write')
            observe.return_value = chain | {'ufs2': {'filesystem_id': 'different'}}
            with self.assertRaises(ValueError): self.action('observe-open-append', expected_mount=chain['mount'])
        state = self.action('inspect')['state']
        self.assertEqual((state['next_phase'], state['pending_action']), (1, 'observe-open-append'))
        self.assertTrue(Path(claim['image']).exists())

    def test_wrong_schema_owner_phase_or_extra_action_fields_never_dispatch(self):
        for extra in ({'schema': True}, {'transaction': '../outside'}, {'force': True}, {'image': '/dev/md0'},
                      {'action': 'format'}, {'expected_mount': {}}, {'action': 'observe-open-write'}):
            with self.assertRaises(ValueError): control.freebsd_fixture_operation(self.request | extra)
        self.guard.assert_not_called()
        self.action('prepare')
        with self.assertRaises(ValueError):
            control.freebsd_fixture_operation(self.request | {'action': 'inspect', 'lock': self.owner | {'token': 'different'}})

    def test_keyfile_credential_is_bound_to_the_original_closed_ufs2_fixture(self):
        with self.assertRaises(ValueError):
            self.action('prepare', profile_filesystem='btrfs', profile_credential='keyfile')
        self.guard.assert_not_called()
        source = self.action('prepare', profile_filesystem='ufs2', profile_credential='keyfile')
        self.assertEqual(source['claim']['profile_credential'], 'keyfile')
        with self.assertRaises(ValueError):
            self.action('inspect', profile_filesystem='ufs2')
        ready = self.action('inspect', profile_filesystem='ufs2', profile_credential='keyfile')
        self.assertEqual(ready['claim'], source['claim'])
        with self.assertRaises(ValueError):
            self.action('observe-open-write', profile_filesystem='ufs2', profile_credential='keyfile',
                        expected_mount={})


class FreeBSDFixtureDirectoryControls(unittest.TestCase):
    def test_native_mount_rows_private_inode_replacement_and_nonempty_leaf_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(control, 'root_path', side_effect=lambda path: path):
            root = Path(temporary).resolve()
            claim = {}
            for name in ('source_parent', 'mountpoint'):
                path = root / name
                path.mkdir(mode=0o700)
                claim[name] = str(path)
                claim[name + '_identity'] = control.mount_root_metadata(path.stat())
            rows = b'/dev/root / ufs rw 1 1\n'
            query = lambda argv: {'exit': 0, 'stdout': rows, 'stderr': b''}
            control.freebsd_fixture_directories(claim, query)
            rows += ('/dev/md7.eli ' + claim['mountpoint'] + ' ufs rw 0 0\n').encode()
            with self.assertRaises(ValueError): control.freebsd_fixture_directories(claim, query)
            control.freebsd_fixture_directories(claim, query, mounted=True)
            rows = b'/dev/root / ufs rw 1 1\n'
            leaf = Path(claim['mountpoint']) / 'preserve'
            leaf.write_bytes(b'bytes')
            with self.assertRaises(ValueError): control.freebsd_fixture_directories(claim, query)
            leaf.unlink()
            Path(claim['source_parent']).rename(root / 'original')
            Path(claim['source_parent']).mkdir(mode=0o700)
            with self.assertRaises(ValueError): control.freebsd_fixture_directories(claim, query)


class FreeBSDFixtureProgramControls(unittest.TestCase):
    def test_frozen_program_compiles_without_product_dispatch_or_caller_imports(self):
        source = control.administrator_freebsd_fixture_source()
        compile(source, '<freebsd-fixture>', 'exec')
        self.assertLess(len(source.encode()), 128*1024)
        for forbidden in ('import lurker_lab', 'from lurker_lab', 'newfs', 'luksFormat', 'shutil.rmtree', "'detach'", "'umount'"):
            self.assertNotIn(forbidden, source)
        with tempfile.TemporaryDirectory() as temporary:
            for packet in (b'{}', b'{"schema":1,"schema":1}', b'x'*32769):
                value = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', source], input=packet,
                                       cwd=temporary, capture_output=True)
                self.assertEqual((value.returncode, value.stderr), (1, b''))
                self.assertEqual(json.loads(value.stdout)['state'], 'refused')
            self.assertEqual(list(Path(temporary).iterdir()), [])
