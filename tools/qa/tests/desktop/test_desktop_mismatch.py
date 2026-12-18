"""Ordered S07 receipt and cleanup controls; no product acceptance credit."""

from copy import deepcopy
from datetime import timedelta
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from lurker_lab.common.records import atomic_json, json_bytes, sha256_file
from lurker_lab.suites.cases import Case
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.desktop.desktop_mismatch import RETIREMENT, desktop_mismatch
from lurker_lab.suites.desktop.desktop_mismatch_recipe import desktop_mismatch_recipe
from lurker_lab.suites.schema import case_key
from test_schema import plan


WINDOW = {'pid': 9876, 'window': '0xabe', 'width': 1160, 'height': 820}
PHASES = [('password', 15), ('unequal-confirmation', 18), ('destination', 21), ('size', 24),
          ('equal-confirmation-control', 29), ('unequal-restored', 34), ('password-retained', 37),
          ('unequal-after-click', 42), ('password-after-click', 45)]
ACTIONS = (['click', 'key', 'text'] * 4 + ['click', 'key', 'key'] * 4 + ['click', 'key', 'text', 'key', 'key'] * 2
           + ['click', 'key', 'key', 'click', 'key'] + ['click', 'key', 'key'] * 2)
GOOD = {'schema': 1, 'scope': 'linux-desktop-mismatch', 'status': 'passed', 'reason': 'ok', 'cleanup': 'clean', 'retained': [],
        'desktop': {'status': 'passed', 'cleanup': 'clean', 'retained': [],
                    'inputs': [{'status': 'passed', 'action': action} for action in ACTIONS],
                    'states': [{'window': WINDOW, 'input_count': 0, 'selection_verified': False}]
                              + [{'window': WINDOW, 'input_count': n, 'selection_verified': True} for _, n in PHASES],
                    'observations': {'window': WINDOW, 'normal_close_sent': True, 'desktop_exit': 0}},
        'mismatch': {'phases': [{'phase': name, 'input_count': n} for name, n in PHASES],
                     'target_directory_unchanged': True},
        'helper_execution': {'state': 'completed', 'unexpected_executions': 0, 'retirement': RETIREMENT, 'resources_closed': True},
        'private_home_unchanged': True, 'target_directory_unchanged': True, 'helper_processes_closed': True}


class MismatchRecipeControls(unittest.TestCase):
    def test_native_recipe_binds_installed_product_and_fixed_profile(self):
        from lurker_lab.suites.planning.catalog import LINUX
        for host in LINUX:
            recipe = desktop_mismatch_recipe(host)
            self.assertEqual(case_key(recipe['key'])[7:9], ['desktop', 'unequal-confirmation'])
            self.assertEqual(recipe['requires'][0].split('/')[:2], [host, 'B05'])
            self.assertEqual(len(recipe['assertions']), 17)
            self.assertEqual(recipe['parameters']['helper_observation'], 'exact-inode-fanotify-two-controls')
        for host, system in (('freebsd', 'FreeBSD'), ('netbsd', 'NetBSD'), ('dragonflybsd', 'DragonFly'), ('openbsd', 'OpenBSD')):
            recipe = desktop_mismatch_recipe(host)
            self.assertEqual(recipe['parameters']['system'], system)
            self.assertEqual(recipe['parameters']['helper_observation'], 'inherited-desktop-ktrace-two-controls')
            self.assertEqual(recipe['requires'][0].split('/')[:2], [host, 'B05'])
        with self.assertRaises(ValueError):
            desktop_mismatch_recipe('macos')


class MismatchReceiptControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / 'source'
        (self.source / 'lurker').mkdir(parents=True)
        (self.source / 'lurker/Cargo.toml').write_text('[workspace.dependencies]\nslint = {default-features=false, features=["renderer-software"]}\n')
        archive = self.root / 'tools.zip'
        archive.write_bytes(b'fixed archive control')
        self.inputs = SimpleNamespace(source=self.source, environment={'PATH': '/usr/bin:/bin'},
            tools={'python': sys.executable, 'cc': '/usr/bin/cc'}, tools_archive=archive, tools_sha256=sha256_file(archive))
        self.identity = SimpleNamespace(host_id='debian', system='Linux', uid=os.getuid())
        self.owner = {'uid': os.getuid(), 'token': '2' * 32}
        self.state = {'installed': {'files': {'usr/lib/lurker/bin/lurker-helper': {'executable': True, 'sha256': '1' * 64}}},
                      'package_transaction': {'lock': self.owner}}
        self.inventory = {'valid': True, 'mounts': ['initial'], 'devices': ['initial']}

    def execute(self, value=None, *, after=None, omit=False, eventual=None):
        recipe = desktop_mismatch_recipe('debian')
        row = {name: recipe[name] for name in ('key', 'id', 'host', 'suite', 'requires')}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(), assertions=[item['id'] for item in recipe['assertions']])
        frozen = plan()
        frozen.update(hosts=['debian'], plan=[row], deadline=utc_text(utc_now() + timedelta(minutes=5)))
        directory = self.root / uuid.uuid4().hex
        case = Case(frozen, row, recipe, '1' * 64, directory / 'results', directory / 'work')
        value = deepcopy(GOOD if value is None else value)
        descriptor = {'path': '/fixed/control', 'sha256': '1' * 64}
        def admitted(current, state):
            current.artifact_sha256 = '3' * 64
            current.check('installed-artifact-match', True)
            current.check('installed-desktop-admitted', True)
            return descriptor
        def inventory(current, inputs, identity, environment, label, **kwargs):
            self.assertIn(current.status, {'PASS', 'FAIL'})
            observed = after if label == 'storage-after' and after is not None else self.inventory
            current.add_evidence(label, observed)
            return None, observed
        def operation(label, argv, cwd, environment, **kwargs):
            self.assertEqual(label, 'desktop-mismatch-run')
            if not omit:
                atomic_json(case.work / 'mismatch/result.json', value)
            if eventual is not None:
                atomic_json(case.work / 'mismatch/eventual.json', eventual)
            return {'status': 'completed', 'exit': 0 if value['status'] == 'passed' else 1,
                    'argv': argv, 'duration_ms': 1, 'published_log': None}
        with patch('lurker_lab.suites.desktop.desktop_mismatch.platform.system', return_value='Linux'), \
             patch('lurker_lab.suites.desktop.desktop_mismatch.installed_desktop', side_effect=admitted), \
             patch('lurker_lab.suites.desktop.desktop_mismatch.desktop_prerequisites', return_value={'Xvfb': descriptor, 'xauth': descriptor}), \
             patch('lurker_lab.suites.desktop.desktop_mismatch.shutil.which', return_value=sys.executable), \
             patch('lurker_lab.suites.desktop.desktop_mismatch.prepare_linux_inventory'), \
             patch('lurker_lab.suites.desktop.desktop_mismatch.capture_storage', side_effect=inventory), \
             patch('lurker_lab.suites.desktop.desktop_mismatch.compile_x11_probe', return_value=descriptor), \
             patch('lurker_lab.suites.desktop.desktop_mismatch.installed_package_unchanged', return_value={'bytes_match': True, 'admin_owned': True}), \
             patch.object(case, 'operation', side_effect=operation) as dispatched:
            result = case.run(lambda current: desktop_mismatch(current, self.inputs, self.identity, self.state, self.owner))
        return result, case, dispatched

    def test_every_acceptance_check_and_frozen_driver_are_required(self):
        result, _, dispatched = self.execute()
        self.assertEqual((result['status'], result['cleanup'], len(result['steps'])), ('PASS', 'clean', 17))
        argv = dispatched.call_args.args[1]
        self.assertEqual(argv[:4], [sys.executable, '-I', '-B', '-c'])
        self.assertEqual(argv[-3], str(self.inputs.tools_archive))

    def test_missing_display_blocks_only_after_proving_inventory_preserved(self):
        value = deepcopy(GOOD)
        value.update(status='blocked', desktop={'status': 'blocked', 'processes': [], 'inputs': []},
                     helper_execution=None, mismatch=None, private_home_unchanged=False, target_directory_unchanged=False)
        result, _, _ = self.execute(value)
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('BLOCKED', 'display', 'clean'))
        result, _, _ = self.execute(value, after=self.inventory | {'devices': ['changed']})
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))

    def test_missing_selection_after_click_cannot_pass(self):
        value = deepcopy(GOOD)
        value['desktop']['states'][-1]['selection_verified'] = False
        result, _, _ = self.execute(value)
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'mismatch-fields-confirmed'))

    def test_extra_helper_execution_cannot_pass_despite_clean_display(self):
        value = deepcopy(GOOD)
        value['helper_execution']['unexpected_executions'] = 1
        result, _, _ = self.execute(value)
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']), ('FAIL', 'helper-execution-absence', 'clean'))

    def test_missing_native_control_cannot_pass(self):
        value = deepcopy(GOOD)
        value['helper_execution']['retirement']['events'] = 1
        result, _, _ = self.execute(value)
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'helper-execution-absence'))

    def test_new_session_state_holds_the_original_package_transaction(self):
        value = deepcopy(GOOD)
        value['private_home_unchanged'] = False
        result, case, _ = self.execute(value)
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']), ('FAIL', 'private-home-unchanged', 'retained'))
        self.assertTrue(case.retained)

    def test_missing_result_or_changed_storage_cannot_release_resources(self):
        for arguments, check in (({'omit': True}, 'display-result-valid'),
                                  ({'after': {'valid': True, 'mounts': ['new'], 'devices': ['initial']}}, 'storage-unchanged')):
            result, case, _ = self.execute(**arguments)
            self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']), ('FAIL', check, 'retained'))
            self.assertTrue(case.retained)

    def test_eventual_cleanup_does_not_replace_the_failed_first_observation(self):
        value = deepcopy(GOOD)
        value.update(status='failed', cleanup='retained', retained=[{'role': 'helper-execution-observer', 'pid': 123}])
        value['helper_processes_closed'] = False
        result, _, _ = self.execute(value, eventual={'schema': 1, 'helper_processes_closed': True, 'desktop_resources_closed': True, 'cleanup': 'clean'})
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']), ('FAIL', 'helper-processes-closed', 'clean'))
