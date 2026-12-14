"""Check Mac refusal procedures without running product or native storage commands."""

import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.macos_storage_refusal import MacDirectoryRefusal, MacFileRefusal, MacVeraCryptRefusal
from lurker_lab.suites.qualification_scope import DIRECTORY_ENGINES, refusal_scope_keys
from lurker_lab.suites.storage_options_recipe import macos_storage_refusal_recipe


BACKENDS = ('apple', 'apfs', 'veracrypt', *DIRECTORY_ENGINES)
SECRET = b'opaque-test-only'
MODULE = 'lurker_lab.suites.macos_storage_refusal'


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

    def test_existing_destinations_use_the_real_prompt_contract_and_no_force(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                fixture = self.fixture('V07', backend)
                fixture.exercise(SECRET)
                case = fixture.case
                self.assertEqual([row['id'] for row in case.pending], ['cleanup-complete'])
                request = case.private_terminal_operation.call_args.args
                self.assertEqual(request[1][:5], [fixture.binary, 'create', '--type', backend, str(fixture.source)])
                self.assertNotIn('--force', request[1])
                self.assertEqual(request[6], [SECRET, SECRET] if backend == 'apfs' else [])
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
