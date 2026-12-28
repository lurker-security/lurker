"""Check Mac refusal procedures without running product or native storage commands."""

from contextlib import contextmanager
import os
import plistlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.macos.macos_storage_refusal import MacDirectoryRefusal, MacFileRefusal, MacVeraCryptRefusal
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES, refusal_scope_keys
from lurker_lab.suites.storage.storage_options_recipe import macos_storage_refusal_recipe
from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics
from lurker_lab.suites.interfaces.terminal_worker import output_options


BACKENDS = ('apple', 'veracrypt', *DIRECTORY_ENGINES)
SECRET = b'opaque-test-only'
MODULE = 'lurker_lab.suites.macos.macos_storage_refusal'


@contextmanager
def local_volume(fixture):
    fd = os.open(fixture.mountpoint, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd, os.fstat(fd).st_dev
    finally:
        os.close(fd)


class MacStorageRefusalControls(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch(MODULE + '.installed_package_unchanged',
                                return_value={'bytes_match': True, 'admin_owned': True}))

    def fixture(self, identifier, backend):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        recipe = macos_storage_refusal_recipe(next(key for key in refusal_scope_keys('macos')
                                                   if key.split('/')[1:3] == [identifier, backend]))
        case = Mock(recipe=recipe, work=root, retained=[])
        case.pending = list(recipe['assertions'][2:])

        def check(label, value, **_details):
            expected = case.pending.pop(0)
            self.assertEqual(label, expected['id'])
            if value != expected['expected']:
                raise CaseFailed(label)
            return value

        case.check.side_effect = check
        case.private_terminal_operation.return_value = {
            'status': 'completed', 'exit': 1, 'protocol_valid': True, 'argv': [], 'duration_ms': 1,
            'published_log': 'logs/test.log', 'diagnostics': {'existing-destination': True}}
        cls = MacDirectoryRefusal if backend in DIRECTORY_ENGINES else (
            MacVeraCryptRefusal if backend == 'veracrypt' else MacFileRefusal)
        fixture = object.__new__(cls)
        fixture.case, fixture.backend, fixture.package = case, backend, {}
        fixture.binary, fixture.environment, fixture.inputs = '/installed/lurker', {}, object()
        fixture.identity = SimpleNamespace(uid=os.getuid())
        fixture.source = root / 'vault'
        fixture.mountpoint = str(root / 'mount')

        def backing():
            Path(fixture.mountpoint).mkdir(mode=0o700)
            fixture.backing = {'device': root.stat().st_dev}
            case.check('plain-apfs-image-admitted', True)

        fixture.prepare_backing = Mock(side_effect=backing)
        fixture.listing = Mock(return_value=[])
        fixture.resources = Mock(return_value=({}, [], []))
        fixture.closed_fixture = Mock(return_value=True)
        fixture.retire = fixture.detached = Mock(return_value=True)
        return fixture

    def vault(self, identifier, backend):
        self.enterContext(patch('lurker_lab.suites.macos.macos_refusal_checks.held_volume', local_volume))
        fixture = self.fixture(identifier, backend)
        case = fixture.case
        fixture.volume = fixture.source_identity = None
        root = {'device': 15, 'inode': 18}
        fixture.observe = Mock(return_value={'root': root} if backend in DIRECTORY_ENGINES else {'uuid': 'native-id'})

        def sessions(source, point):
            if source != fixture.source:
                return []
            device, inode = fixture.source_identity
            return [{'backend': backend, 'source': str(source), 'mountpoint': str(point),
                     'source_identity': {'device': device, 'inode': inode}, 'mounted_directory': root}]

        self.enterContext(patch('lurker_lab.suites.macos.macos_refusal_checks.case_sessions', side_effect=sessions))
        fixture.native = Mock(return_value=plistlib.dumps({'encrypted': backend == 'apple'}))

        proof = Path(fixture.mountpoint) / 'refusal-proof.bin'
        sealed = case.work / 'closed-proof'

        def close(label, *args):
            proof.rename(sealed)
            case.check(label, 0)

        def terminal(label, action, operands, passphrase):
            self.assertEqual(passphrase, SECRET)
            if action == 'create':
                if backend in DIRECTORY_ENGINES:
                    fixture.source.mkdir(mode=0o700)
                    (fixture.source / 'ciphertext').write_bytes(b'sealed')
                else:
                    with fixture.source.open('xb') as file:
                        os.fchmod(file.fileno(), 0o600)
                        file.write(b'sealed')
                        if backend == 'veracrypt':
                            file.truncate(512 * 1024**2)
            elif label == 'reopen':
                sealed.rename(proof)
            case.check(label + '-terminal-protocol', True)
            case.check(label + '-exit', 0)

        fixture.terminal = Mock(side_effect=terminal)
        case.command.side_effect = close
        case.private_terminal_operation.return_value['diagnostics'] = {
            next(iter(choices)): True for choices in case.recipe['parameters']['private_diagnostics'].values()}
        return fixture

    def test_wrong_credential_is_distinct_and_reopen_reads_the_same_payload(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                fixture = self.vault('V04', backend)
                fixture.exercise(SECRET)
                case = fixture.case
                request = case.private_terminal_operation.call_args.args
                self.assertEqual(request[1], [fixture.binary, 'mount', '--method', backend, str(fixture.source), fixture.mountpoint])
                self.assertEqual(len(request[6]), 1)
                self.assertNotEqual(request[6], [SECRET])
                self.assertEqual([call.args[0] for call in fixture.terminal.call_args_list], ['create', 'open', 'reopen'])
                self.assertEqual([row['id'] for row in case.pending], ['cleanup-complete'])

    def test_wrong_credential_cannot_modify_ciphertext_or_leave_a_session(self):
        for backend in ('apple', 'gocryptfs'):
            fixture = self.vault('V04', backend)
            command = fixture.case.private_terminal_operation

            def mutate(*args, **kwargs):
                path = fixture.source / 'ciphertext' if fixture.source.is_dir() else fixture.source
                path.write_bytes(b'changed')
                return command.return_value

            command.side_effect = mutate
            with self.assertRaisesRegex(CaseFailed, 'wrong-source-unchanged'):
                fixture.exercise(SECRET)
        fixture = self.vault('V04', 'apple')
        fixture.closed_fixture.side_effect = [True, True, True, False]
        with self.assertRaisesRegex(CaseFailed, 'wrong-native-resources-absent'):
            fixture.exercise(SECRET)

    def test_failed_cryptomator_open_must_release_the_session_even_without_a_mount(self):
        fixture = self.vault('V04', 'cryptomator')
        del fixture.closed_fixture
        fixture.plaintext_closed = Mock(return_value=True)
        retained = {'backend': 'cryptomator', 'mount_identity': None, 'fence': {'armed': True}}
        with (patch(MODULE + '.case_sessions', side_effect=[[], [], [], [retained]]),
              self.assertRaisesRegex(CaseFailed, 'wrong-native-resources-absent')):
            fixture.exercise(SECRET)

    def test_backend_startup_diagnostics_are_private_and_specific_to_the_assigned_engine(self):
        for backend in ('gocryptfs', 'cryfs'):
            recipe = self.fixture('V04', backend).case.recipe
            diagnostics = recipe['parameters']['private_diagnostics']['wrong']
            options = output_options(True, diagnostics)
            self.assertEqual(options['output_policy'], 'withhold')
            self.assertFalse(any(terminal_diagnostics(b'other mount failed (exit status: 1)', diagnostics).values()))
            error = (backend + ' mount failed (exit status: 1). Evidence retained at ...').encode()
            self.assertTrue(terminal_diagnostics(error, diagnostics)['startup'])

    def test_wrong_exit_without_matching_diagnostic_is_insufficient(self):
        fixture = self.vault('V04', 'cryptomator')
        fixture.case.private_terminal_operation.return_value['diagnostics'] = {'unrelated': True}
        with self.assertRaisesRegex(CaseFailed, 'wrong-diagnostic'):
            fixture.exercise(SECRET)

    def test_duplicate_uses_live_original_and_real_alias_then_reopens(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                fixture = self.vault('V05', backend)
                case, directory = fixture.case, backend in DIRECTORY_ENGINES
                command = case.private_terminal_operation

                def inspect(label, argv, work, environment, inputs, prompts, credentials, **kwargs):
                    path, other = map(Path, argv[-2:])
                    self.assertTrue(path.samefile(fixture.source))
                    self.assertNotEqual(str(other), fixture.mountpoint)
                    self.assertTrue(other.is_dir())
                    expected = directory
                    self.assertEqual(credentials, [SECRET] if expected else [])
                    diagnostics = case.recipe['parameters']['private_diagnostics'][label]
                    tracked = terminal_diagnostics(b'lurker: Session is already mounted.', diagnostics)
                    self.assertEqual(any(tracked.values()), not directory and label == 'same-source')
                    if label == 'same-source':
                        self.assertEqual(path, fixture.source)
                    else:
                        self.assertNotEqual(path, fixture.source)
                        self.assertEqual(path.is_symlink(), directory)
                        if not directory:
                            self.assertEqual(path.lstat().st_nlink, 2)
                    return command.return_value

                command.side_effect = inspect
                fixture.exercise(SECRET)
                self.assertEqual([call.args[0] for call in command.call_args_list], ['same-source', 'alias-source'])
                self.assertIsNone(fixture.duplicate)
                self.assertEqual([row['id'] for row in case.pending], ['cleanup-complete'])

    def test_apple_alias_needs_a_duplicate_diagnostic_after_the_tracked_session_refusal(self):
        fixture = self.vault('V05', 'apple')
        command = fixture.case.private_terminal_operation
        command.side_effect = [command.return_value | {'diagnostics': {'tracked-session': True}},
                               command.return_value | {'diagnostics': {'duplicate-vault': False}}]
        with self.assertRaisesRegex(CaseFailed, 'alias-source-diagnostic'):
            fixture.exercise(SECRET)
        self.assertEqual(fixture.source.stat().st_nlink, 1)

    def test_duplicate_cannot_leave_a_second_mount_or_change_the_original_payload(self):
        fixture = self.vault('V05', 'apple')
        command = fixture.case.private_terminal_operation

        def residue(label, argv, *args, **kwargs):
            (Path(argv[-1]) / 'residue').touch()
            return command.return_value

        command.side_effect = residue
        with self.assertRaisesRegex(CaseFailed, 'same-source-and-mount-unchanged'):
            fixture.exercise(SECRET)
        self.assertFalse(fixture.cleanup()['clean'])
        fixture = self.vault('V05', 'cryfs')
        command = fixture.case.private_terminal_operation

        def change(label, argv, *args, **kwargs):
            if label == 'alias-source':
                (Path(fixture.mountpoint) / 'refusal-proof.bin').write_bytes(b'wrong')
            return command.return_value

        command.side_effect = change
        with self.assertRaisesRegex(CaseFailed, 'alias-source-payload-unchanged'):
            fixture.exercise(SECRET)

    def test_busy_close_holds_only_the_original_mount_and_releases_for_normal_close(self):
        original = os.getcwd()
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                fixture = self.vault('V06', backend)
                case, command = fixture.case, fixture.case.private_terminal_operation

                def inspect(label, argv, work, environment, inputs, prompts, credentials, **kwargs):
                    self.assertEqual(label, 'busy')
                    self.assertEqual(os.getcwd(), fixture.mountpoint)
                    self.assertEqual(argv, [fixture.binary, 'close', '--method', backend, fixture.mountpoint])
                    self.assertEqual((prompts, credentials), ([], []))
                    return command.return_value

                command.side_effect = inspect
                fixture.exercise(SECRET)
                self.assertEqual(os.getcwd(), original)
                self.assertEqual([call.args[0] for call in case.command.call_args_list], ['open-close-exit', 'reopen-close-exit'])
                self.assertEqual([row['id'] for row in case.pending], ['cleanup-complete'])

    def test_busy_close_fails_on_accepted_close_or_changed_inventory_and_restores_cwd(self):
        original = os.getcwd()
        fixture = self.vault('V06', 'apple')
        fixture.case.private_terminal_operation.return_value['exit'] = 0
        with self.assertRaisesRegex(CaseFailed, 'busy-exit'):
            fixture.exercise(SECRET)
        self.assertEqual(os.getcwd(), original)
        fixture = self.vault('V06', 'cryptomator')
        fixture.resources.side_effect = ['original', 'held', 'changed']
        with self.assertRaisesRegex(CaseFailed, 'busy-source-and-mount-unchanged'):
            fixture.exercise(SECRET)
        self.assertEqual(os.getcwd(), original)
        fixture.case.command.assert_not_called()

    def test_existing_destinations_use_the_real_prompt_contract_and_no_force(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                fixture = self.fixture('V07', backend)
                fixture.exercise(SECRET)
                case = fixture.case
                self.assertEqual([row['id'] for row in case.pending], ['cleanup-complete'])
                request = case.private_terminal_operation.call_args.args
                self.assertEqual(request[1][:5], [fixture.binary, 'create', '--method', backend, str(fixture.source)])
                self.assertNotIn('--force', request[1])
                self.assertEqual(request[5:7], ([], []))
                self.assertEqual(fixture.closed_fixture.call_count, 2)

    def test_existing_directory_refusal_detects_mutation_even_if_exit_and_diagnostic_match(self):
        fixture = self.fixture('V07', 'cryfs')
        command = fixture.case.private_terminal_operation

        def mutate(*args, **kwargs):
            (fixture.source / 'sentinel').write_bytes(b'changed')
            return command.return_value

        command.side_effect = mutate
        with self.assertRaisesRegex(CaseFailed, 'destination-unchanged'):
            fixture.exercise(SECRET)

    def test_a_new_session_or_wrong_exit_cannot_pass(self):
        fixture = self.fixture('V07', 'veracrypt')
        fixture.closed_fixture.side_effect = [True, False]
        with self.assertRaisesRegex(CaseFailed, 'no-active-create-session'):
            fixture.exercise(SECRET)
        fixture = self.fixture('V07', 'apple')
        fixture.case.private_terminal_operation.return_value['exit'] = 0
        with self.assertRaisesRegex(CaseFailed, 'refuse-exit'):
            fixture.exercise(SECRET)
