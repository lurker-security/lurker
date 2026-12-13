import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from lurker_lab.common.records import atomic_json, json_bytes, read_json
from lurker_lab.suites.bundles import EvidenceTimestampChanged, regular_bytes
from lurker_lab.suites.frozen import freeze_archive, verify_archive
from test_schema import plan


def frozen_inputs(template=b"canonical template"):
    value = plan()
    recipe = {"assertions": [{"id": "compile", "comparison": "exact", "expected": 0}], "artifact_kind": "none"}
    recipe_sha = hashlib.sha256(json_bytes(recipe)).hexdigest()
    value["plan"][0]["recipe_sha256"] = recipe_sha
    tools = {"schema": 1, "commit": value["suite_commit"], "tree": "f" * 40,
             "files": {"_assets/report.html.j2": hashlib.sha256(template).hexdigest()}}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("lurker_lab/_assets/report.html.j2", template)
        archive.writestr("lurker_lab/_build.json", json_bytes(tools))
    source = {"commit": value["product_commit"], "tree": value["product_tree"], "ref": "refs/heads/lurker-source",
              "sha256": hashlib.sha256(b"source").hexdigest(), "bytes": 6}
    inputs = {"catalog.json": json_bytes({"schema": 1, "kind": "pilot", "recipes": {recipe_sha: recipe}}),
              "fixtures.json": json_bytes({"schema": 1, "kind": "pilot", "payloads": {}}), "inventory.json": json_bytes({"schema": 1}),
              "profiles.json": json_bytes({"schema": 1}), "presentation.json": json_bytes({"schema": 1}),
              "report.html.j2": template, "source.bundle": b"source", "source.json": json_bytes(source),
              "tools.zip": buffer.getvalue(), "tools.json": json_bytes(tools)}
    value["fixtures_sha256"] = hashlib.sha256(inputs["fixtures.json"]).hexdigest()
    value["inventory_sha256"] = hashlib.sha256(inputs["inventory.json"]).hexdigest()
    return value, inputs


class FrozenArchiveTests(unittest.TestCase):
    def test_package_plan_binds_target_and_excludes_product_source(self):
        value, inputs = frozen_inputs()
        host, = value["hosts"]
        catalog = json.loads(inputs["catalog.json"])
        inputs["catalog.json"] = json_bytes(catalog | {"kind": "qa"})
        for name in ("source.bundle", "source.json", "profiles.json"):
            del inputs[name]
        inputs["packages.json"] = json_bytes({host: {"problem": "package unavailable"}})
        value.update(schema=3, product_commit=None, product_tree=None,
                     packages_sha256=hashlib.sha256(inputs["packages.json"]).hexdigest())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            freeze_archive(root / "valid", value, inputs)
            with self.assertRaisesRegex(ValueError, "exclude source"):
                freeze_archive(root / "source", value, inputs | {"source.bundle": b"source"})
            with self.assertRaisesRegex(ValueError, "inventory differs"):
                freeze_archive(root / "changed", value, inputs | {"packages.json": b"{}"})

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "round"

    def test_archive_verifies_offline_and_cannot_be_overwritten(self):
        value, inputs = frozen_inputs()
        first = freeze_archive(self.root, value, inputs)
        self.assertEqual(first, verify_archive(self.root))
        self.assertEqual(first["plan"]["suite_commit"], value["suite_commit"])
        with self.assertRaisesRegex(ValueError, "already exists"):
            freeze_archive(self.root, value, inputs)
        (self.root / "fixtures.json").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "input bytes changed"):
            verify_archive(self.root)

    def test_incomplete_selection_or_mismatched_bundle_never_publishes(self):
        for mutation in ("missing", "template", "source", "recipe", "zip"):
            value, inputs = frozen_inputs()
            if mutation == "missing":
                del inputs["profiles.json"]
            elif mutation == "template":
                inputs["report.html.j2"] = b"different asset"
            elif mutation == "source":
                inputs["source.bundle"] = b"different source"
            elif mutation == "recipe":
                value["plan"][0]["recipe_sha256"] = "0" * 64
            else:
                inputs["tools.zip"] = b"not a zip"
            with self.subTest(mutation=mutation), self.assertRaises((ValueError, zipfile.BadZipFile)):
                freeze_archive(self.root, value, inputs)
            self.assertFalse(self.root.exists())

    def test_frozen_content_retries_one_change_time_transition_and_still_requires_the_digest(self):
        value, inputs = frozen_inputs()
        frozen = freeze_archive(self.root, value, inputs)
        for second in ('stable', 'changed', 'unstable'):
            attempts = []

            def read(root, name):
                if name != 'source.bundle':
                    return regular_bytes(root, name)
                attempts.append(name)
                if len(attempts) == 1 or second == 'unstable':
                    raise EvidenceTimestampChanged('evidence changed during verification')
                return regular_bytes(root, name) if second == 'stable' else b'forged'

            with self.subTest(second=second), patch('lurker_lab.suites.frozen.regular_bytes', side_effect=read):
                if second == 'stable':
                    self.assertEqual(verify_archive(self.root), frozen)
                else:
                    with self.assertRaises(ValueError):
                        verify_archive(self.root)
                self.assertEqual(len(attempts), 2)

    def test_unsafe_input_path_cannot_write_outside_the_archive(self):
        value, inputs = frozen_inputs()
        inputs["../outside"] = b"untrusted"
        with self.assertRaisesRegex(ValueError, "unsafe"):
            freeze_archive(self.root, value, inputs)
        self.assertFalse((self.root.parent / "outside").exists())

    def test_relabeling_input_hashes_cannot_replace_a_frozen_recipe(self):
        value, inputs = frozen_inputs()
        freeze_archive(self.root, value, inputs)
        catalog = read_json(self.root / "catalog.json")
        next(iter(catalog["recipes"].values()))["assertions"][0]["expected"] = 1
        atomic_json(self.root / "catalog.json", catalog)
        lock = read_json(self.root / "inputs.json")
        data = (self.root / "catalog.json").read_bytes()
        entry = next(item for item in lock["files"] if item["path"] == "catalog.json")
        entry.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        atomic_json(self.root / "inputs.json", lock)
        with self.assertRaisesRegex(ValueError, "recipe differs"):
            verify_archive(self.root)


if __name__ == "__main__":
    unittest.main()
