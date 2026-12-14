from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.build.macos_release import build_macos
from lurker_lab.build.pipeline import recipes
from lurker_lab.build.stage import BuildStopped, Stage
from lurker_lab.common.records import atomic_json, sha256_file


class MacBuildFailureTests(unittest.TestCase):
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
                        patch('lurker_lab.build.macos_release.source_clean', lambda case, _: case.check('source-clean', True)), \
                        self.assertRaises(BuildStopped) as caught:
                    build_macos(stage, inputs, identity, root / 'cache', {}, {}, {'macos-dmg': {'verified': True}})
                self.assertEqual(caught.exception.status, expected)
                self.assertEqual(bool(stage.retained), expected == 'ERROR')
