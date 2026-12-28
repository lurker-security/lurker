from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.engine import macos_dmg
from lurker_build.engine.macos_release import build_macos, checked_worker
from lurker_build.engine.pipeline import recipes
from lurker_build.engine.stage import BuildStopped, Stage
from lurker_build.common.records import atomic_json, sha256_file


class MacBuildFailureTests(unittest.TestCase):
    def test_dmg_audit_errors_reach_the_collected_command_log(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = root / 'request.json'
            atomic_json(request, {})
            result = dict(valid=False, retained=True, error='input mismatch', cleanup_error='detach failed')
            with patch.object(macos_dmg, 'inspect_dmg', return_value=result), redirect_stderr(StringIO()) as log:
                status = macos_dmg.main(['--request', str(request), '--sha256', sha256_file(request),
                                        '--journal', str(root), '--output', str(root / 'result.json')])
            self.assertEqual(status, 1)
            self.assertEqual(log.getvalue().splitlines(), ['input mismatch', 'detach failed'])

    def test_abort_releases_only_a_stopped_compiler_before_dmg_creation(self):
        for step, keep in [('veracrypt', False), ('filesystems', True), ('products', False),
                           ('dmg', True), ('attach', True), ('unreaped', True)]:
            with self.subTest(step=step), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                stage = Stage(root, 'B04', recipes('macos', '1.0.0')['B04'], None)
                journal = stage.work / 'journal'
                (journal / step).mkdir(parents=True)
                if step == 'products':
                    (journal / 'filesystems').mkdir()
                    atomic_json(journal / 'filesystems/result.json', {'exit': 0})
                if step == 'unreaped':
                    stage.retained.append({'kind': 'process'})
                inputs = SimpleNamespace(source=root, environment={})
                label = 'staged-manifest-valid' if step == 'attach' else 'native-build-exit'
                with (patch.object(stage, 'operation', side_effect=BuildStopped('ABORTED', 'operator')),
                      self.assertRaises(BuildStopped) as stopped):
                    checked_worker(stage, label, [], inputs, None, journal)
                self.assertEqual(stopped.exception.status, 'ABORTED')
                self.assertEqual(bool(stage.retained), keep)

    def test_only_a_confirmed_failure_before_packaging_releases_the_workspace(self):
        for failed, expected in [('veracrypt', 'FAIL'), ('dmg', 'ERROR'), (None, 'ERROR')]:
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                stage = Stage(root, 'B04', recipes('macos', '1.0.0')['B04'], None)
                identity = SimpleNamespace(system='Darwin', host_id='macos', arch='arm64')
                inputs = SimpleNamespace(tools_archive=Path(__file__), tools_sha256=sha256_file(__file__),
                                         source=root, product={'commit': 'a', 'tree': 'b'}, jobs=1,
                                         tools={'python': 'python'}, environment={'CARGO_TARGET_DIR': str(root / 'target')})
                journal = stage.work / 'native-build-pipeline'
                if failed:
                    child = journal / failed
                    child.mkdir(parents=True)
                    log = child / 'native.log'
                    log.write_bytes(b'compiler failed')
                    atomic_json(child / 'result.json', {'exit': 1, 'log_sha256': sha256_file(log)})
                atomic_json(stage.work / 'macos-build-result.json', {'built': False})
                result = dict(status='completed', exit=1, duration_ms=1, published_log='failure')
                with patch.object(stage, 'operation', return_value=result), \
                        patch('lurker_build.engine.macos_release.source_clean', lambda case, _: case.check('source-clean', True)), \
                        self.assertRaises(BuildStopped) as caught:
                    build_macos(stage, inputs, identity, root / 'cache', {}, {}, {'macos-dmg': {'verified': True}})
                self.assertEqual(caught.exception.status, expected)
                self.assertEqual(bool(stage.retained), expected == 'ERROR')
