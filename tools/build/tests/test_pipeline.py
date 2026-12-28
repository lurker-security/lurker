from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.build import pipeline
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.packages import SUFFIX
from lurker_lab.common.records import atomic_bytes, sha256_file
import lurker_lab

# Compare the builder to the original schema 1 and 2 source-round assertions.
with patch.object(lurker_lab, "__path__", [*lurker_lab.__path__,
                     str(Path(__file__).resolve().parents[2] / "lurker-test-suites/src/lurker_lab")]):
    from lurker_lab.suites.planning.catalog import pilot_recipes


class ReleaseControls(unittest.TestCase):
    def test_preserve_original_creation_assertions(self):
        for host in HOST_IDS:
            original = {row["id"]: row for row in pilot_recipes(host, "a" * 64)}
            recipes = pipeline.recipes(host, "0.1.0")
            self.assertEqual(recipes["B04"]["assertions"], original["B04"]["assertions"])
            if host != "macos":
                self.assertEqual(recipes["B05"]["assertions"], [original["B05"]["assertions"][i] for i in (0, 2, 3)])

    def test_exactly_one_release_and_no_second_dmg(self):
        self.assertEqual(set(pipeline.PACKAGERS), set(HOST_IDS) - {"macos"})
        for host in HOST_IDS:
            with self.subTest(host=host), tempfile.TemporaryDirectory() as root:
                calls = []
                def build(stage, inputs, identity, cache, state, *args):
                    calls.append("release")
                    for check in stage.recipe["assertions"]:
                        stage.check(check["id"], check["expected"])
                    if identity.host_id == "macos":
                        publish(stage, state, "staged", "archive")

                def package(stage, inputs, identity, state, *args):
                    calls.append("package")
                    stage.check("native-package-exit", 0)
                    stage.check("native-package-valid", True)
                    publish(stage, state, "candidate", "path")

                def publish(stage, state, key, field):
                    path = stage.result_root / "evidence" / ("sample" + SUFFIX[host])
                    atomic_bytes(path, b"sample")
                    state[key] = {field: path, "sha256": sha256_file(path), "version": "1.2.3"}

                report = {"stages": [], "retained": []}
                with (patch.object(pipeline, "build_unix", build), patch.object(pipeline, "build_macos", build),
                      patch.dict(pipeline.PACKAGERS, {host: package}),
                      patch.object(pipeline, "source_clean", lambda stage, inputs: stage.check("source-clean", True))):
                    path, record = pipeline.produce(Path(root), SimpleNamespace(product={"commit": "a" * 40}),
                                                    SimpleNamespace(host_id=host), None, {}, {}, "1.2.3", None,
                                                    report, lambda name: None)
                self.assertEqual(calls, ["release"] if host == "macos" else ["release", "package"])
                self.assertEqual(record["sha256"], sha256_file(path))
                self.assertEqual(record["path"], pipeline.package_name(host))
