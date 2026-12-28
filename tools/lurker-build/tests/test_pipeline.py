from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_build.engine import pipeline
from lurker_build.common.inventory import HOST_IDS
from lurker_build.common.packages import SUFFIX
from lurker_build.common.records import atomic_bytes, sha256_file
from lurker_build.common.recipes.release_profile import BACKENDS, LINUX, PRODUCTS


class ReleaseControls(unittest.TestCase):
    def test_preserve_original_creation_assertions(self):
        for host in HOST_IDS:
            def check(name, expected=True, comparison="exact"):
                return {"id": name, "comparison": comparison, "expected": expected}

            backends = sorted(BACKENDS["linux" if host in LINUX else host])
            recipes = pipeline.recipes(host, "0.1.0")
            self.assertEqual(recipes["B04"]["assertions"], [
                check("source-clean"), check("native-build-exit", 0), check("staged-manifest-valid"),
                check("staged-products", PRODUCTS, "set"), check("backend-set", backends, "set")])
            if host != "macos":
                self.assertEqual(recipes["B05"]["assertions"], [
                    check("source-clean"), check("native-package-exit", 0), check("native-package-valid")])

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
