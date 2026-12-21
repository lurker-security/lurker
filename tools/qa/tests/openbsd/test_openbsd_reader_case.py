from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.suites.cases import Case
from lurker_lab.suites.bsd import bsd_reader_admin
from lurker_lab.suites.bsd.bsd_reader_admin import BACKEND, CLI, administrator_source
from lurker_lab.suites.bsd.bsd_reader_case import bsd_reader_case, reader_observations
from lurker_lab.suites.bsd.bsd_reader_recipe import openbsd_reader_recipe


PRODUCT = "1" * 40
CLI_SHA = "2" * 64
BACKEND_SHA = "3" * 64
SEED_SHA = "4" * 64
PAYLOAD_SHA = "5" * 64
LOCK = {"seeds": {"ext4": {"bytes": 8192, "sha256": SEED_SHA}},
        "payloads": {"page.txt": {"sha256": PAYLOAD_SHA}}}
REQUEST = {"filesystem": "ext4", "product_commit": PRODUCT, "cli_sha256": CLI_SHA, "backend_sha256": BACKEND_SHA}


def observation(create_refusal=True):
    payload = {"page.txt": PAYLOAD_SHA}
    record = {
        "filesystem": "ext4", "commit": PRODUCT, "backend": "veracrypt", "binary_sha256": CLI_SHA,
        "backend_sha256": BACKEND_SHA, "seed": LOCK["seeds"]["ext4"], "native_reader": "passed",
        "native_reader_sha256": payload, "observed_sha256_0": payload, "readonly_observed_0": True,
        "reader_extent": {"offset": 32768, "bytes": 8192, "image_bytes": 40960},
        "cli_mount_0": {"exit_code": 0, "prompts": 1, "timed_out": False}, "write_refused_0": "EROFS",
        "cli_unmount_0": {"exit_code": 0, "prompts": 0, "timed_out": False}, "mount_remaining": False,
    }
    if create_refusal:
        record["create_refused"] = {"exit": 1, "target_absent": True}
    return {"status": "observed", "exit": 0, "record": record, "seed_preserved": True}


class OpenBSDReaderCaseTests(unittest.TestCase):
    def test_openbsd_reader_limits_the_filesystem_and_mount_path(self):
        request = dict(host="openbsd", owner={"host_id": "openbsd"}, transaction="7" * 32, try_create=True)
        with patch.object(bsd_reader_admin, "sys") as system, patch.object(bsd_reader_admin, "guard_owner"), \
                patch.object(bsd_reader_admin, "root_directory", side_effect=RuntimeError("stop at root")) as root:
            for name in ("apfs", "xfs"):
                system.stdin.buffer.read.return_value = json_bytes(request | {"filesystem": name})
                with self.assertRaisesRegex(ValueError, "invalid BSD reader selection"):
                    bsd_reader_admin.admin_main()
            root.assert_not_called()
            system.stdin.buffer.read.return_value = json_bytes(request | {"filesystem": "ext4"})
            with self.assertRaisesRegex(RuntimeError, "stop at root"):
                bsd_reader_admin.admin_main()
            path = Path(root.call_args.args[0]) / request["transaction"] / "import-ext4-12345678"
            for name in ("mount", "native"):
                self.assertLess(len(os.fsencode(path / name)), 90)

    def test_verified_reader_and_create_refusal_are_distinct_observations(self):
        self.assertTrue(all(reader_observations(observation(), REQUEST, LOCK).values()))
        reader = reader_observations(observation(create_refusal=False), REQUEST, LOCK)
        self.assertFalse(reader.pop("reader-create-refused"))
        self.assertTrue(all(reader.values()))

    def test_wrong_reader_identity_or_additional_prompt_cannot_pass(self):
        for field, value in (("seed", {"bytes": 8192, "sha256": "0" * 64}),
                             ("cli_mount_0", {"exit_code": 0, "prompts": 2, "timed_out": False}),
                             ("reader_extent", {"offset": 32768, "bytes": 4096, "image_bytes": 36864})):
            with self.subTest(field=field):
                measured = observation()
                measured["record"][field] = value
                self.assertFalse(reader_observations(measured, REQUEST, LOCK)["native-reader-open"])

    def test_compiled_administrator_program_uses_the_protected_reader_scripts(self):
        for host in ("openbsd", "freebsd"):
            with self.subTest(host=host):
                code = administrator_source(host)
                compile(code, host + "-reader-admin", "exec")
                self.assertIn("guard_owner(request", code)
                self.assertIn("lurker_lab/_assets/bsd-readers/", code)

    def test_freebsd_requires_the_bound_md_provider_and_restored_native_resources(self):
        request = REQUEST | {"host": "freebsd", "filesystem": "apfs"}
        lock = LOCK | {"seeds": {"apfs": LOCK["seeds"]["ext4"]}}
        measured = observation(create_refusal=False)
        record = measured["record"]
        record.update(filesystem="apfs", reader_provider="/dev/md11", cli_mount=record["cli_mount_0"],
                      cli_unmount=record["cli_unmount_0"], readonly_observed=True,
                      payload_sha256=record["observed_sha256_0"], write_probe={"status": "refused", "errno": "EROFS"},
                      resources_restored=True)
        self.assertTrue(all(reader_observations(measured, request, lock).values()))
        record["reader_provider"] = "/dev/ada1"
        record["resources_restored"] = False
        checks = reader_observations(measured, request, lock)
        self.assertFalse(checks["native-reader-open"])
        self.assertFalse(checks["reader-closed"])

    @unittest.skipIf(os.getuid() == 0, "requires an ordinary login account")
    def test_unchanged_inventory_retires_only_the_original_case(self):
        for stable in (True, False):
            with self.subTest(stable=stable), tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
                root = Path(temp)
                tool = root / "reader"
                tool.touch(mode=0o700)
                recipe = openbsd_reader_recipe("ext4", "V03")
                row = dict(key=recipe["key"], host="openbsd", recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                           assertions=[item["id"] for item in recipe["assertions"]])
                case = Case({"round": "reader-control"}, row, recipe, "6" * 64, root / "facts", root / "work", "8" * 64)
                module = "lurker_lab.suites.bsd.bsd_reader_case."
                stack.enter_context(patch(module + "platform.system", return_value="OpenBSD"))
                stack.enter_context(patch.dict(module + "READER_TOOLS", ext4=str(tool)))
                stack.enter_context(patch(module + "read_json", return_value={
                    "reader_seeds": {"available": True, "sha256": "7" * 64, "path": "reader-bundle"}}))
                stack.enter_context(patch(module + "BUNDLE_SHA256", "7" * 64))
                stack.enter_context(patch(module + "sha256_file", return_value="7" * 64))
                stack.enter_context(patch(module + "openbsd_guard.root_path", side_effect=lambda path, **_: path))
                stack.enter_context(patch(module + "openbsd_guard.administrator_python", return_value="/usr/local/bin/python3.15"))
                stack.enter_context(patch(module + "administrator_source", return_value="fixed administrator program"))

                def installed(current, _state):
                    current.check("installed-artifact-match", True)
                    return CLI

                stack.enter_context(patch(module + "installed_candidate", side_effect=installed))
                stack.enter_context(patch(module + "installed_package_unchanged", return_value={
                    "bytes_match": True, "admin_owned": True}))
                stack.enter_context(patch(module + "seed_lock", return_value=json_bytes(LOCK)))
                stack.enter_context(patch(module + "capture_storage", side_effect=[
                    (None, {"valid": True, "mounted": []}),
                    (None, {"valid": True, "mounted": [] if stable else ["unexpected mount"]})]))
                operations = []

                def operation(label, argv, cwd, environment, *, control_input):
                    operations.append(control_input)
                    path = root / (label + ".json")
                    atomic_json(path, observation(create_refusal=False) if label == "reader-run"
                                else {"status": "removed", "removed": True})
                    return {"exit": 0, "log": str(path), "published_log": "logs/native.txt", "retained": False}

                stack.enter_context(patch.object(case, "operation", side_effect=operation))
                stack.enter_context(patch.object(case, "cleanup_operation", side_effect=operation))
                inputs = SimpleNamespace(tools_archive=root / "tools.zip", tools_sha256="7" * 64,
                                         environment={}, product={"commit": PRODUCT})
                identity = SimpleNamespace(host_id="openbsd", system="OpenBSD", uid=os.getuid(), sudo="/usr/local/bin/sudo")
                state = {"installed": {"files": {CLI.lstrip("/"): {"sha256": CLI_SHA},
                                                 BACKEND.lstrip("/"): {"sha256": BACKEND_SHA}}}}
                receipt = case.run(lambda current: bsd_reader_case(current, inputs, identity, state,
                                                                   root / "archive", {"token": "fixture"}))
                self.assertEqual(receipt["status"], "PASS" if stable else "FAIL")
                self.assertEqual(len(operations), 2 if stable else 1)
                if stable:
                    self.assertEqual(operations[0].replace(b'"run"', b'"retire"', 1), operations[1])
                    self.assertFalse(case.retained)
                else:
                    self.assertEqual(case.retained[0]["kind"], "openbsd-reader-fixture")
