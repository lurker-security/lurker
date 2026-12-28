import json
from pathlib import Path
import unittest

from lurker_build.engine.cargo_observations import MANIFESTS, artifacts, tests


SOURCE = Path("/fixture/source")
BINARY = "/fixture/target/debug/deps/lurker_core-native"


def artifact(manifest="lurker/crates/lurker-core/Cargo.toml", test=False):
    return {"reason": "compiler-artifact", "manifest_path": str(SOURCE / manifest),
            "package_id": "path+file:///fixture/source/lurker/crates/lurker-core#lurker-core@0.1.0",
            "target": {"name": "lurker_core", "kind": ["lib"]}, "profile": {"test": test},
            "fresh": False, "executable": BINARY if test else None, "filenames": [BINARY]}


def messages(*values):
    return "\n".join(json.dumps(value) for value in values).encode() + b"\n"


def test_log(summary="test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s"):
    return messages(artifact(test=True), {"reason": "build-finished", "success": True}) + (
        f"     Running unittests src/lib.rs ({BINARY})\nrunning 2 tests\n"
        "test ordinary ... ok\ntest native ... ignored\n" + summary + "\n"
        "   Doc-tests lurker_core\nrunning 1 test\n"
        "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    ).encode()


class CargoObservationTests(unittest.TestCase):
    def test_workspace_members_come_from_native_manifest_artifacts(self):
        data = messages(*(artifact(name) for name in MANIFESTS), {"reason": "build-finished", "success": True})
        result = artifacts(data, SOURCE)
        self.assertTrue(result["complete"])
        self.assertEqual(result["members"], sorted(MANIFESTS.values()))
        external = artifact("../other/Cargo.toml")
        result = artifacts(data + messages(external), SOURCE)
        self.assertEqual(len(result["artifacts"]), 4)

    def test_compilation_needs_one_success_marker_and_valid_artifact_fields(self):
        record = artifact()
        record["filenames"] = "not an array"
        result = artifacts(messages(record, {"reason": "build-finished", "success": True}), SOURCE)
        self.assertFalse(result["complete"])
        self.assertTrue(result["errors"])
        for markers in ([], [False], [True, True]):
            data = messages(artifact(), *({"reason": "build-finished", "success": value} for value in markers))
            with self.subTest(markers=markers):
                self.assertFalse(artifacts(data, SOURCE)["complete"])

    def test_native_test_binaries_and_doctests_have_separate_counts(self):
        result = tests(test_log(), SOURCE)
        self.assertTrue(result["complete"], result["errors"])
        self.assertEqual(result["executed"], 1)
        self.assertEqual(result["ignored"], 2)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["programs"][0]["binary"], BINARY)
        self.assertEqual(result["programs"][1]["doctest"], "lurker_core")

    def test_missing_binary_wrong_counts_and_truncated_summaries_are_incomplete(self):
        for data in (test_log().replace(BINARY.encode(), b"/foreign/test", 1),
                     test_log().replace(b"running 2 tests", b"running 3 tests"),
                     test_log().replace(b"0 failed; 1 ignored", b"1 failed; 0 ignored", 1),
                     test_log().split(b"test result:")[0]):
            with self.subTest(data=data[-150:]):
                self.assertFalse(tests(data, SOURCE)["complete"])

    def test_measured_failure_is_not_overridden_by_a_build_success_marker(self):
        data = test_log("test result: FAILED. 0 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s")
        result = tests(data, SOURCE)
        self.assertTrue(result["complete"], result["errors"])
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["executed"], 1)


if __name__ == "__main__":
    unittest.main()
