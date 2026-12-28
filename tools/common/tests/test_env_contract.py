"""Cross-check the tool snapshots consumed by independent workers."""

from pathlib import Path
import unittest

from lurker_lab.common.recipes.linux_filesystem import RECIPE


class EnvContractTests(unittest.TestCase):
    def test_env_inputs_match_the_release_manifests(self):
        tools = Path(__file__).resolve().parents[2]
        env = tools / "lurker-env/src/lurker_env/common"
        build = tools / "common/src/lurker_lab/common"
        for path in [*env.glob("dependencies/*.json"), env / "macos_dmg_inputs.json"]:
            with self.subTest(path=path.name):
                self.assertEqual(path.read_bytes(), (build / path.relative_to(env)).read_bytes())
        for name in RECIPE:
            self.assertTrue((tools.parent / name).is_file(), name)
