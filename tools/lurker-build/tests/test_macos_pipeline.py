from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.recipes.macos_inputs import ASSETS
from lurker_build.engine.macos_pipeline import SCRIPT, build, build_commands, copy_reference, main, native_command, validate_request
from lurker_build.engine.macos_release import build_macos, native_path
from lurker_build.engine.pipeline import recipes
from lurker_build.engine.stage import BuildStopped, Stage


class MacPipelineControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = self.root / 'source'
        for name in ASSETS:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'fixed asset')
        self.request = {'source': str(self.source), 'product': {'commit': 'a' * 40, 'tree': 'b' * 40},
                        'target': str(self.root / 'target'), 'cache': str(self.root / 'cache'), 'jobs': 2, 'architecture': 'arm64',
                        'assets': {name: hashlib.sha256(b'fixed asset').hexdigest() for name in ASSETS},
                        'tools': {name: str(Path(sys.executable).resolve()) for name in ('git', 'python', 'cargo', 'rustc', 'maven')},
                        'environment': {'PATH': '/usr/bin:/bin', 'JAVA_HOME': str(self.root / 'jdk'), 'CARGO_TARGET_DIR': str(self.root / 'target')},
                        'runtime': {'python': str(Path(sys.executable).resolve()), 'context': {'python': {'sha256': sha256_file(Path(sys.executable).resolve())}, 'inputs': {'pinned': True}},
                                    'site': str(self.root / 'private-site'), 'files': {'fixed-file': 'c' * 64}}}

    def validate(self, request):
        with patch('lurker_build.engine.macos_pipeline.runtime_inputs', return_value={'pinned': True}), \
             patch('lurker_build.engine.macos_pipeline.runtime_inventory', return_value={'fixed-file': 'c' * 64}):
            return validate_request(request)

    def test_request_binds_selected_sdk_and_separate_private_build_paths(self):
        self.assertEqual(self.validate(self.request), self.request)
        for mutate in (lambda r: r.update(target=r['source']),
                       lambda r: r['environment'].update(PYTHONPATH='/uncontrolled/modules'),
                       lambda r: r['runtime']['context']['python'].update(sha256='d' * 64),
                       lambda r: r['assets'].update(LICENSE='e' * 64),
                       lambda r: r.update(jobs=0)):
            value = deepcopy(self.request)
            mutate(value)
            with self.assertRaises(ValueError):
                self.validate(value)

    def test_release_resolves_linked_site_parent_before_native_dispatch(self):
        alias = self.root / 'srv'
        alias.symlink_to(self.root, target_is_directory=True)
        stage = Stage(alias / 'job', 'B04', recipes('macos', '1.0.0')['B04'], None)
        identity = SimpleNamespace(system='Darwin', host_id='macos', arch='arm64')
        environment = self.request['environment'] | {'CARGO_TARGET_DIR': str(alias / 'target')}
        inputs = SimpleNamespace(source=alias / 'source', product=self.request['product'], jobs=2,
                                 tools_archive=Path(__file__), tools_sha256=sha256_file(__file__),
                                 tools=self.request['tools'], environment=environment)
        with patch('lurker_build.engine.macos_release.source_clean'), \
                patch.object(stage, 'operation', side_effect=BuildStopped('BLOCKED', 'no launch')) as launch, \
                self.assertRaises(BuildStopped):
            build_macos(stage, inputs, identity, alias / 'cache', {}, self.request['assets'],
                        {'macos-dmg': self.request['runtime']})
        argv = launch.call_args.args[1]
        journal = Path(argv[argv.index('--journal') + 1])
        self.assertEqual(journal, stage.work.resolve() / 'native-build-pipeline')
        self.assertEqual(Path(argv[argv.index('--progress') + 1]), alias / 'job/progress.json')
        request = read_json(argv[argv.index('--request') + 1])
        self.assertEqual(self.validate(request), self.request)
        (self.root / 'target').symlink_to(self.source)
        with self.assertRaises(ValueError):
            native_path(alias / 'target')

    def test_mac_progress_identifies_live_child_log_before_completion(self):
        journal, progress = self.root / 'journal', self.root / 'progress.json'
        git = self.request['product']
        replies = [git['commit'].encode(), git['tree'].encode(), b'', None, subprocess.CalledProcessError(1, 'folders')]
        with (patch('lurker_build.engine.macos_pipeline.validate_request'),
              patch('lurker_build.engine.macos_pipeline.native_command', side_effect=replies),
              patch('sys.platform', 'darwin'), patch('os.uname', return_value=SimpleNamespace(machine='arm64')),
              patch('os.geteuid', return_value=501), self.assertRaises(subprocess.CalledProcessError)):
            build(self.request, journal, progress)
        state = read_json(progress)
        self.assertEqual((state['stage'], state['command'], state['current'], state['total']), ('b04', 'folders', 1, 7))
        self.assertEqual(state['log'], str(journal / 'folders/native.log'))

    def test_full_build_command_plan_selects_native_backends_without_installation(self):
        commands = dict(build_commands(self.request, self.root / 'references'))
        self.assertEqual(list(commands), ['veracrypt', 'folders', 'cryptomator', 'filesystems', 'products', 'launcher', 'dmg'])
        self.assertEqual(commands['veracrypt'][-2:], ['--fuse-runtime', 'macfuse'])
        self.assertIn(str(Path(self.request['target']) / 'release/macos-filesystems'), commands['filesystems'])
        self.assertEqual(commands['products'][2:4], ["--manifest-path", "lurker/Cargo.toml"])
        self.assertIn('aarch64-apple-darwin', commands['products'])
        self.assertEqual(commands['dmg'][-6:-4], ['--prebuilt-dir', str(self.root / 'references')])
        self.assertEqual(commands['dmg'][-4:], ['--folder-backends', 'gocryptfs', 'cryfs', 'cryptomator'])
        self.assertNotIn('--test', commands['cryptomator'])
        self.assertTrue(all('sudo' not in argv and '/Applications' not in argv for argv in commands.values()))
        intel = deepcopy(self.request)
        intel['architecture'] = 'x86_64'
        self.assertIn('x86_64-apple-darwin', dict(build_commands(intel, self.root / 'references'))['products'])

    def test_script_wrapper_uses_private_site_and_controls_only_its_child_environment(self):
        site = self.root / 'private-site'
        site.mkdir()
        (site / 'inert_sdk_probe.py').write_text('value = "selected-private-sdk"\n')
        scripts = self.source / 'tools/lurker-build/src'
        scripts.mkdir(parents=True)
        builder = scripts / 'probe.py'
        builder.write_text('import inert_sdk_probe,json,os,sys;print(json.dumps({"sdk":inert_sdk_probe.value,"jobs":os.environ["CARGO_BUILD_JOBS"],"argv":sys.argv,"mask":os.umask(0o022)}))')
        result = subprocess.run([sys.executable, '-I', '-B', '-c', SCRIPT, str(site), '2', str(builder), '--probe'], capture_output=True, text=True, check=True)
        value = json.loads(result.stdout)
        self.assertEqual(value, {'sdk': 'selected-private-sdk', 'jobs': '2', 'argv': [str(builder), '--probe'], 'mask': 0o022})
        self.assertFalse((site / '__pycache__').exists())
        self.assertFalse((scripts / '__pycache__').exists())

    def test_hardlinked_cargo_outputs_get_independent_stable_audit_copies(self):
        source = self.root / 'compiled'
        source.write_bytes(b'fixed code bytes' * 4)
        alias = self.root / 'cargo-deps-alias'
        os.link(source, alias)
        destination = self.root / 'reference'
        copy_reference(source, destination)
        self.assertEqual(destination.read_bytes(), source.read_bytes())
        self.assertEqual(source.stat().st_nlink, 2)
        self.assertEqual(destination.stat().st_nlink, 1)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o755)
        link = self.root / 'linked-input'
        link.symlink_to(source.name)
        with self.assertRaises(OSError):
            copy_reference(link, self.root / 'bad-reference')

    def test_changed_request_fails_before_build_and_preserves_a_fixed_result(self):
        request, output, journal = self.root / 'request.json', self.root / 'output.json', self.root / 'journal'
        atomic_json(request, self.request)
        result = main(['--request', str(request), '--sha256', '0' * 64, '--journal', str(journal), '--output', str(output)])
        self.assertEqual(result, 1)
        self.assertFalse(read_json(output)['built'])
        self.assertFalse(journal.exists())

    def test_native_child_logs_have_terminal_identity_and_are_not_restarted(self):
        environment = {'PATH': '/usr/bin:/bin'}
        command = [sys.executable, '-I', '-c', 'import sys;print("fixed native output");print("fixed diagnostic", file=sys.stderr)']
        self.assertEqual(native_command(self.root, 'child', command, self.root, environment, capture=True), b'fixed native output\n')
        terminal = read_json(self.root / 'child/result.json')
        self.assertEqual(terminal['exit'], 0)
        self.assertEqual(terminal['log_sha256'], sha256_file(self.root / 'child/native.log'))
        self.assertEqual((self.root / 'child/stderr.log').read_bytes(), b'fixed diagnostic\n')
        self.assertEqual(terminal['stderr_sha256'], sha256_file(self.root / 'child/stderr.log'))
        self.assertGreater(read_json(self.root / 'child/process.json')['pid'], 0)
        with self.assertRaises(FileExistsError):
            native_command(self.root, 'child', command, self.root, environment)
        with self.assertRaises(subprocess.CalledProcessError):
            native_command(self.root, 'failed-child', [sys.executable, '-I', '-c', 'raise SystemExit(7)'], self.root, environment)
        self.assertEqual(read_json(self.root / 'failed-child/result.json')['exit'], 7)
