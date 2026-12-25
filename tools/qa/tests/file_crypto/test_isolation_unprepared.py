from contextlib import ExitStack
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_root import incomplete_devfs, retire_unprepared_root


class IsolationUnpreparedControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.journal = Path(temporary.name).resolve()
        root = self.journal / 'root'
        root.mkdir()
        info = root.stat()
        self.claim = {'transaction': 'a'*32, 'lock': {'uid': os.getuid()}, 'specification': {'files': []}}
        self.process = {'pid': 123, 'signature': 'original birth', 'signature_tz': 'UTC'}
        self.created = self.claim | {'root': {'device': info.st_dev, 'inode': info.st_ino}, 'process': self.process}
        self.tree = [{'path': '/', 'device': info.st_dev, 'inode': info.st_ino, 'mode': stat.S_IFDIR | 0o700,
                      'uid': 0, 'gid': 0, 'links': 2}]
        self.output = self.journal / 'stdout'
        self.output.write_text('')

    def test_truncated_mount_requires_the_original_full_commands_and_a_unique_new_devfs(self):
        module = 'lurker_lab.suites.file_crypto.isolation_root.'
        journal = self.journal / 'protected' / 'lab' / 'file-roots' / ('a'*32)
        root = journal / 'root'
        point = root / 'dev'
        point.mkdir(parents=True)
        rules = journal / 'device-rules.conf'
        rules.write_text('hide *')
        lease = dict(system='DragonFly', target=str(point), sources=[], underlying=dict(device=root.stat().st_dev))
        (journal / 'device.intent.json').write_text(json.dumps(lease))
        inventory = ['/sbin/mount', '-p']
        before = '/dev/test / ufs rw 0 0\n'
        new = f'devfs {str(point)[:79]} devfs rw 0 0\n'

        def save(i, argv, output):
            directory = journal / f'device-probe-{i}'
            directory.mkdir(exist_ok=True)
            data = output.encode()
            (directory / 'stdout').write_bytes(data)
            (directory / 'result.json').write_text(json.dumps(dict(
                process=dict(argv=argv), exit=0, stderr=dict(bytes=0), stdout=dict(sha256=hashlib.sha256(data).hexdigest()))))

        save(0, inventory, before)
        save(1, ['/sbin/mount', '-t', 'devfs', 'devfs', str(point)], '')
        save(2, ['/sbin/devfsctl', '-a', '-f', str(rules), '-m', str(point)], '')
        save(3, inventory, before + new)
        real_stat = Path.lstat
        def fake_stat(path):
            info = real_stat(path)
            return info if path != point else os.stat_result((*info[:2], 9999999, *info[3:]))
        with patch(module+'PREVIOUS_ROOT_BASE', str(journal.parent)), patch('platform.system', return_value='DragonFly'), \
                patch(module+'root_record', side_effect=lambda p: json.loads(p.read_text())), \
                patch(module+'native_file_devices', return_value=[]), patch(module+'root_path', side_effect=lambda p,*a:p), \
                patch.object(Path, 'lstat', fake_stat):
            record = incomplete_devfs(journal, root)
            self.assertEqual(record['mount']['target'], str(point)[:79])
            self.assertEqual(record['target'], str(point))
            save(0, inventory, before + new)
            with self.assertRaisesRegex(ValueError, 'ambiguous'):
                incomplete_devfs(journal, root)
            save(0, inventory, before)
            save(1, ['/sbin/mount', '-t', 'devfs', 'devfs', str(point)[:79]], '')
            with self.assertRaisesRegex(ValueError, 'unverified'):
                incomplete_devfs(journal, root)

    def control(self, *, live=False, busy=False):
        stack = ExitStack()
        self.addCleanup(stack.close)
        module = 'lurker_lab.suites.file_crypto.isolation_root.'
        stack.enter_context(patch(module+'root_record', return_value=self.created))
        stack.enter_context(patch(module+'root_path', side_effect=lambda value, *args: Path(value)))
        self.output.write_text('original birth\n' if live else '')
        stack.enter_context(patch(module+'native_query', return_value={'exit': 0 if live else 1,
            'stdout': {'path': str(self.output)}, 'stderr': {'path': str(self.output), 'bytes': 0}}))
        stack.enter_context(patch(module+'root_tree', side_effect=lambda *args, **kwargs: copy.deepcopy(self.tree)))
        refs = stack.enter_context(patch(module+'root_references', return_value={'processes': [456] if busy else []}))
        save = stack.enter_context(patch(module+'save_record'))
        return refs, save

    def test_only_verified_ordinary_unstarted_creation_can_be_retired(self):
        _, save = self.control()
        result = retire_unprepared_root(self.journal, self.claim)
        self.assertEqual((result['state'], result['execution_started'], result['root_absent']), ('retired-unprepared', False, True))
        self.assertFalse((self.journal/'root').exists())
        self.assertEqual([call.args[0].name for call in save.call_args_list], ['retire.intent.json', 'retired.json'])

    def test_live_preparer_or_later_root_user_retains_the_original_tree(self):
        for options in ({'live': True}, {'busy': True}):
            with self.subTest(options=options):
                references, save = self.control(**options)
                with self.assertRaises(ValueError):
                    retire_unprepared_root(self.journal, self.claim)
                if options.get('busy'):
                    references.assert_called_once()
                else:
                    references.assert_not_called()
                save.assert_not_called()
                self.assertTrue((self.journal/'root').exists())

    def test_changed_root_inode_or_unexpected_file_cannot_be_removed(self):
        self.control()
        self.tree[0]['inode'] += 1
        with self.assertRaisesRegex(ValueError, 'created inode'):
            retire_unprepared_root(self.journal, self.claim)
        self.tree[0]['inode'] -= 1
        self.tree.append({'path': '/foreign', 'device': self.tree[0]['device'], 'inode': 999,
                          'mode': stat.S_IFREG | 0o600, 'uid': 0, 'gid': 0, 'links': 1, 'bytes': 0, 'sha256': '0'*64})
        with self.assertRaisesRegex(ValueError, 'unexpected runtime file'):
            retire_unprepared_root(self.journal, self.claim)
        self.assertTrue((self.journal/'root').exists())

    def test_device_intent_success_execution_or_uncertain_retirement_always_refuses_this_route(self):
        for name in ('device.intent.json', 'prepared.json', 'runs', 'retire.intent.json'):
            path = self.journal/name
            path.touch()
            with self.assertRaisesRegex(ValueError, 'ownership requiring reconciliation'):
                retire_unprepared_root(self.journal, self.claim)
            path.unlink()

    def public_copy(self, data, *, uid=None):
        self.claim['specification'].update(schema=3, public_input={'control': 'public'})
        self.tree.append({'path': '/work/payload/input.pdf', 'device': self.tree[0]['device'], 'inode': 999,
                          'mode': stat.S_IFREG | 0o600, 'uid': os.getuid() if uid is None else uid,
                          'gid': os.getgid(), 'links': 1, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
        self.control()
        patched = patch('lurker_lab.suites.file_crypto.isolation_root.public_input_bytes', return_value=b'%PDF-public')
        patched.start()
        self.addCleanup(patched.stop)

    def test_partial_fixed_public_copy_can_retire_only_its_verified_prefix(self):
        self.public_copy(b'%PDF-', uid=0)
        self.assertEqual(retire_unprepared_root(self.journal, self.claim)['state'], 'retired-unprepared')

    def test_complete_login_owned_fixed_public_copy_can_retire(self):
        self.public_copy(b'%PDF-public')
        self.assertEqual(retire_unprepared_root(self.journal, self.claim)['state'], 'retired-unprepared')

    def test_unexpected_partial_public_bytes_are_retained(self):
        self.public_copy(b'wrong')
        with self.assertRaisesRegex(ValueError, 'changed public input'):
            retire_unprepared_root(self.journal, self.claim)
        self.assertTrue((self.journal/'root').exists())
