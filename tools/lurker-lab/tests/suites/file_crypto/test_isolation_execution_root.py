from contextlib import ExitStack
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_execution_root import inspect_execution_root
from lurker_lab.suites.file_crypto.isolation_root import root_tree


class ExecutionRootControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.journal = Path(temporary.name).resolve()
        self.root = self.journal/'root'
        self.root.mkdir(mode=0o755)
        (self.root/'bin').mkdir()
        (self.root/'bin/fixture').write_bytes(b'frozen-runtime')
        for name in ('work', 'work/home', 'work/tmp', 'work/payload'):
            (self.root/name).mkdir(mode=0o700)
            os.chown(self.root/name, -1, os.getgid())
        self.public = self.root/'work/payload/input.pdf'
        self.public.write_bytes(b'public-fixture')
        self.public.chmod(0o600)
        self.claim = {'transaction': 'a'*32, 'lock': {'uid': os.getuid()},
                      'specification': {'schema': 3, 'missing': 'gnupg', 'search_path': '/usr/bin'}}
        self.prepared = {'transaction': self.claim['transaction'], 'lock': copy.deepcopy(self.claim['lock']), 'root': str(self.root),
                         'specification_sha256': hashlib.sha256(json.dumps(self.claim['specification'], sort_keys=True).encode()).hexdigest(),
                         'tree': root_tree(self.root)}
        stack = ExitStack()
        self.addCleanup(stack.close)
        module = 'lurker_lab.suites.file_crypto.isolation_execution_root.'
        stack.enter_context(patch(module+'root_path', side_effect=lambda path, *args: path))
        stack.enter_context(patch(module+'root_record', side_effect=lambda _: copy.deepcopy(self.prepared)))
        self.absence = stack.enter_context(patch(module+'absent_candidates', return_value={'absent': True}))

    def inspect(self):
        return inspect_execution_root(self.journal, self.claim)

    def private_file(self, name, data=b'private-fixture'):
        path = self.root/'work'/name
        path.write_bytes(data)
        path.chmod(0o600)
        os.chown(path, -1, os.getgid())
        return path

    def test_fixed_payloads_and_private_home_keep_the_immutable_runtime_unchanged(self):
        for name in ('payload/encrypted.age', 'payload/restored.pdf', 'payload/missing.out', 'payload/.lurker-file-control', 'tmp/control'):
            self.private_file(name)
        home = self.root/'work/home/.gnupg'
        home.mkdir(mode=0o700)
        os.chown(home, -1, os.getgid())
        self.private_file('home/.gnupg/common.conf')
        prepared, observed = self.inspect()
        self.assertEqual(prepared, self.prepared)
        self.assertGreater(len(observed), len(prepared['tree']))
        self.assertEqual(self.public.read_bytes(), b'public-fixture')

    def test_changed_public_bytes_or_an_immutable_runtime_entry_refuses(self):
        self.public.write_bytes(b'changed-public')
        with self.assertRaisesRegex(ValueError, 'sealed public input'):
            self.inspect()
        self.public.write_bytes(b'public-fixture')
        (self.root/'bin/fixture').write_bytes(b'changed-runtime')
        with self.assertRaisesRegex(ValueError, 'immutable runtime'):
            self.inspect()

    def test_replaced_work_directory_identity_or_public_mode_refuses(self):
        home = self.root/'work/home'
        home.rename(home.with_name('old'))
        home.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, 'work directory identity'):
            self.inspect()
        home.rmdir()
        home.with_name('old').rename(home)
        self.public.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'sealed public input'):
            self.inspect()

    def test_unknown_payload_names_public_modes_links_and_special_entries_refuse(self):
        for name in ('payload/unknown', 'foreign'):
            path = self.private_file(name)
            with self.assertRaisesRegex(ValueError, 'unexpected path'):
                self.inspect()
            path.unlink()
        path = self.private_file('payload/encrypted.age')
        path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'unexpected path'):
            self.inspect()
        path.unlink()
        path.symlink_to('/etc/passwd')
        with self.assertRaisesRegex(ValueError, 'link or special'):
            self.inspect()
        path.unlink()
        os.mkfifo(path, 0o600)
        with self.assertRaisesRegex(ValueError, 'link or special'):
            self.inspect()

    def test_retirement_startup_or_changed_preparation_identity_refuses(self):
        for name in ('retire.intent.json', 'retired.json'):
            path = self.journal/name
            path.touch()
            with self.assertRaisesRegex(ValueError, 'original live'):
                self.inspect()
            path.unlink()
        self.prepared['lock']['uid'] += 1
        with self.assertRaisesRegex(ValueError, 'preparation identity'):
            self.inspect()

    def test_excessive_private_bytes_or_entries_and_restored_dependency_refuse(self):
        path = self.private_file('payload/encrypted.age', b'x'*(8*1024*1024+1))
        with self.assertRaisesRegex(ValueError, 'byte bound'):
            self.inspect()
        path.unlink()
        for number in range(129):
            self.private_file('tmp/'+str(number), b'')
        with self.assertRaisesRegex(ValueError, 'entry or byte bound'):
            self.inspect()
        for path in (self.root/'work/tmp').iterdir():
            path.unlink()
        self.absence.return_value = {'absent': False}
        with self.assertRaisesRegex(ValueError, 'missing dependency'):
            self.inspect()
