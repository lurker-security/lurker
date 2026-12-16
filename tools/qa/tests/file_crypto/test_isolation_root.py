import ast
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_authority import native_guards
from lurker_lab.suites.file_crypto.isolation_program import administrator_source
from lurker_lab.suites.file_crypto.isolation_root import retire_unstarted_root, root_operation, root_tree


class IsolationRootControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_isolated_file_worker_can_decide_a_terminal_prompt_with_its_own_globals(self):
        source = ast.parse(administrator_source("DragonFly", "file-case"))
        self.assertIsInstance(source.body[-1], ast.Try)
        source.body.pop()
        namespace = {}
        exec(compile(source, "<fixed-file-isolation>", "exec"), namespace)
        prompt = b"Passphrase: "
        self.assertEqual(namespace["terminal_prompt"](b"\x1b[0m" + prompt, 0, [prompt], 0, None),
                         ("prompt", len(prompt)))

    def test_frozen_programs_compile_without_root_imports_of_mutable_project_code(self):
        for system in ('Linux', 'FreeBSD', 'DragonFly', 'NetBSD', 'OpenBSD'):
            code = administrator_source(system)
            compile(code, '<fixed-native-isolation>', 'exec')
            self.assertNotIn('from lurker_lab', code)
            self.assertNotIn('import lurker_lab', code)
            self.assertLess(len(code.encode()), 128 * 1024)
        with self.assertRaisesRegex(ValueError, 'no administrator adapter'):
            native_guards('Darwin')

    def test_unprivileged_program_refuses_before_creating_a_transaction(self):
        request = {'schema': 1, 'action': 'inspect', 'transaction': 'f'*32, 'lock': {}}
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', administrator_source(platform.system())],
                                input=json.dumps(request).encode(), capture_output=True)
        self.assertEqual(result.returncode, 1)
        value = json.loads(result.stdout)
        self.assertEqual((value['state'], value['error_type']), ('refused', 'ValueError'))

    def test_unknown_fields_actions_and_transaction_names_fail_before_authority_checks(self):
        for request in ({}, {'action': 'run'}, {'schema': 1, 'action': 'inspect', 'transaction': '../root', 'lock': {}},
                         {'schema': 1, 'action': 'inspect', 'transaction': 'a'*32, 'lock': {}, 'root': '/'}):
            with patch('lurker_lab.suites.file_crypto.isolation_root.guard_owner') as guard, self.assertRaises(ValueError):
                root_operation(request)
            guard.assert_not_called()

    def test_sealed_root_records_inode_mode_owner_and_exact_regular_bytes(self):
        target = self.root / 'program'
        target.write_bytes(b'public runtime fixture')
        target.chmod(0o755)
        first = root_tree(self.root)
        self.assertEqual(first[0]['path'], '/')
        self.assertEqual(first[1]['uid'], os.getuid())
        self.assertEqual(first[1]['mode'] & 0o777, 0o755)
        self.assertEqual(len(first[1]['sha256']), 64)
        self.assertEqual(first, root_tree(self.root))
        target.write_bytes(b'changed runtime bytes')
        self.assertNotEqual(first, root_tree(self.root))

    def test_symlinks_and_fifos_cannot_enter_an_unstarted_sealed_root(self):
        link = self.root / 'link'
        link.symlink_to('/etc/passwd')
        with self.assertRaisesRegex(ValueError, 'link or special'):
            root_tree(self.root)
        link.unlink()
        os.mkfifo(self.root / 'fifo', 0o600)
        with self.assertRaisesRegex(ValueError, 'link or special'):
            root_tree(self.root)

    def test_linked_root_and_excessive_depth_are_rejected(self):
        link = self.root / 'root-link'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            root_tree(link)
        link.unlink()
        current = self.root
        for _ in range(34):
            current = current / 'child'
            current.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, 'depth bound'):
            root_tree(self.root)

    def test_unstarted_retirement_refuses_any_execution_or_uncertain_retirement_marker(self):
        for name in ('runs', 'retire.intent.json'):
            marker = self.root / name
            marker.touch()
            with patch('lurker_lab.suites.file_crypto.isolation_root.inspect_prepared') as inspect, \
                    patch('shutil.rmtree') as remove, self.assertRaisesRegex(ValueError, 'ownership requires reconciliation'):
                retire_unstarted_root(self.root, {})
            inspect.assert_not_called()
            remove.assert_not_called()
            marker.unlink()

    def test_live_original_preparer_cannot_be_retired_as_a_terminal_root(self):
        output = self.root / 'ps-output'
        output.write_text('original native process birth\n')
        prepared = {'process': {'pid': 1234, 'signature': output.read_text().strip(), 'signature_tz': 'UTC'}}
        observed = {'exit': 0, 'stdout': {'path': str(output)}, 'stderr': {'bytes': 0}}
        with patch('lurker_lab.suites.file_crypto.isolation_root.inspect_prepared', return_value=prepared), \
                patch('lurker_lab.suites.file_crypto.isolation_root.native_query', return_value=observed), \
                patch('shutil.rmtree') as remove, self.assertRaisesRegex(ValueError, 'process is live or uncertain'):
            retire_unstarted_root(self.root, {})
        remove.assert_not_called()
