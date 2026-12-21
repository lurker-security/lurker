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

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import atomic_json, json_bytes, sha256_file
from lurker_lab.suites.cases import Case
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.desktop.desktop_recipe import desktop_controls_recipe, desktop_smoke_recipe
from lurker_lab.suites.desktop.desktop_smoke import desktop_smoke, prepare_linux_inventory
from lurker_lab.suites.schema import case_key
from test_schema import plan


GOOD = {"schema": 1, "scope": "window-lifecycle", "status": "passed", "reason": "ok", "cleanup": "clean", "retained": [],
        "observations": {"display_ready": True, "window": {"visible": True, "completed": True, "found": True, "window": "0x10"},
                         "window_reply": {"visible": True, "completed": True, "found": True, "window": "0x10"}, "pid_match": True,
                         "software_backend_requested": True,
                         "normal_close_sent": True, "desktop_exit": 0, "display_clean": True}}


class DesktopRecipeTests(unittest.TestCase):
    def test_each_unix_host_has_a_login_desktop_case_after_its_install(self):
        for host in set(HOST_IDS) - {"macos"}:
            recipe = desktop_smoke_recipe(host)
            self.assertEqual(case_key(recipe["key"])[7], "desktop")
            self.assertEqual(recipe["requires"][0].split("/")[:2], [host, "B05"])
            self.assertEqual(recipe["parameters"]["application_signals"], "forbidden")
            self.assertEqual(len(recipe["assertions"]), 16)
            self.assertTrue(recipe["key"].endswith("/x11-window-lifecycle"))
            self.assertEqual(recipe["parameters"]["response_protocol"], "_NET_WM_PING")
        mac = desktop_smoke_recipe("macos")
        self.assertEqual(mac["operation"], "macos-desktop-smoke")
        self.assertTrue(mac["key"].endswith("/macos-accessible-window"))
        self.assertTrue(mac["requires"][0].startswith("macos/B05/"))
        self.assertEqual(mac["parameters"]["close_protocol"], "AXCloseButton")
        self.assertIn("focused-window-confirmed", [item["id"] for item in mac["assertions"]])


class DesktopSmokeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        archive = self.root / "tools.zip"
        archive.write_bytes(b"inert frozen archive for receipt controls")
        self.inputs = SimpleNamespace(product={"commit": None}, environment={"PATH": "/usr/bin:/bin"},
                                      tools={"python": sys.executable, "cc": "/usr/bin/cc"},
                                      tools_archive=archive, tools_sha256=sha256_file(archive))
        self.identity = SimpleNamespace(host_id="debian", system="Linux", uid=os.getuid())
        self.inventory = {"valid": True, "devices": ["initial"], "mounts": ["initial"]}

    def case(self, controls=False):
        recipe = (desktop_controls_recipe if controls else desktop_smoke_recipe)("debian")
        row = {name: recipe[name] for name in ("key", "id", "host", "suite", "requires")}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(), assertions=[item["id"] for item in recipe["assertions"]])
        frozen = plan()
        frozen.update(schema=3, hosts=["debian"], plan=[row], created=utc_text(utc_now()), deadline=utc_text(utc_now() + timedelta(minutes=5)))
        root = self.root / uuid.uuid4().hex
        return Case(frozen, row, recipe, "1" * 64, root / "results", root / "work")

    def execute(self, value=None, *, after=None, missing=False, omit=False, images=None):
        case = self.case(images is not None)
        value = deepcopy(GOOD if value is None else value)
        descriptor = {"path": "/inert/test-tool", "sha256": "1" * 64}

        def admitted(current, state):
            current.artifact_sha256 = "3" * 64
            current.check("installed-artifact-match", True)
            current.check("installed-desktop-admitted", True)
            return descriptor

        def inventory(current, inputs, identity, environment, label, **kwargs):
            result = self.inventory if label == "storage-before" or after is None else after
            current.add_evidence(label, result)
            return None, result

        def operation(label, argv, cwd, environment, **kwargs):
            self.assertEqual(label, "desktop-run")
            if images is not None:
                self.assertIn("--controls", argv)
                value["scope"] = "scripted-input"
                from lurker_lab.suites.desktop.screenshots import encode_png, WIDTH, HEIGHT
                png = encode_png(b"RGBBGR" * (WIDTH * HEIGHT // 2))
                frames = case.work / "display/frames"
                frames.mkdir(parents=True)
                for name in images:
                    (frames / (name + ".png")).write_bytes(png)
            if not omit:
                atomic_json(case.work / "display/result.json", value)
            return {"status": "completed", "exit": 0 if value["status"] == "passed" else 1,
                    "argv": argv, "duration_ms": 1, "published_log": None}

        tools = dict.fromkeys(("Xvfb", "xauth"), None if missing else descriptor)
        with patch("lurker_lab.suites.desktop.desktop_smoke.platform.system", return_value="Linux"), \
             patch("lurker_lab.suites.desktop.desktop_smoke.installed_desktop", side_effect=admitted), \
             patch("lurker_lab.suites.desktop.desktop_smoke.desktop_prerequisites", return_value=tools), \
             patch("lurker_lab.suites.desktop.desktop_smoke.prepare_linux_inventory"), \
             patch("lurker_lab.suites.desktop.desktop_smoke.capture_storage", side_effect=inventory) as capture, \
             patch("lurker_lab.suites.desktop.desktop_smoke.compile_x11_probe", return_value=descriptor), \
             patch("lurker_lab.suites.desktop.desktop_smoke.installed_package_unchanged", return_value={"bytes_match": True, "admin_owned": True}), \
             patch.object(case, "operation", side_effect=operation) as dispatched:
            result = case.run(lambda current: desktop_smoke(current, self.inputs, self.identity, {}))
        return result, case, capture, dispatched

    def test_scripted_observations_produce_every_ordered_assertion_and_final_inventory(self):
        result, case, capture, dispatched = self.execute()
        self.assertEqual((result["status"], result["cleanup"], len(result["steps"])), ("PASS", "clean", 16))
        self.assertEqual(capture.call_count, 2)
        self.assertEqual(case.retained, [])
        dispatched.assert_called_once()

    def test_controls_require_all_approved_images_and_keep_checked_frames_on_failure(self):
        from lurker_lab.suites.desktop.desktop_controls import SCREENSHOTS

        for labels, status in [(SCREENSHOTS, "PASS"), (SCREENSHOTS[:2], "FAIL")]:
            with self.subTest(status=status):
                result, case, capture, _ = self.execute(images=[*labels, "unused"])
                self.assertEqual((result["status"], result["cleanup"]), (status, "clean"))
                self.assertEqual(capture.call_count, 2)
                images = [item for item in case.evidence if item.startswith("screenshots/")]
                self.assertEqual([item.split("-", 1)[1] for item in images], [n + ".png" for n in labels])

    def test_window_failure_is_preserved_after_normal_close_and_storage_cleanup(self):
        value = deepcopy(GOOD)
        value["status"] = "failed"
        value["observations"]["window"]["visible"] = False
        result, _, capture, _ = self.execute(value)
        self.assertEqual((result["status"], result["steps"][-1]["id"], result["cleanup"]), ("FAIL", "owned-window-visible", "clean"))
        self.assertEqual(capture.call_count, 2)

    def test_different_reply_window_fails_after_normal_close_and_keeps_cleanup(self):
        value = deepcopy(GOOD)
        value["observations"]["window_reply"]["window"] = "0x20"
        result, case, capture, _ = self.execute(value)
        self.assertEqual((result["status"], result["steps"][-1]["id"], result["cleanup"]),
                         ("FAIL", "owned-window-responsive", "clean"))
        self.assertEqual(case.retained, [])
        self.assertEqual(capture.call_count, 2)

    def test_refused_close_retains_native_children_without_a_second_inventory_command(self):
        value = deepcopy(GOOD)
        value.update(status="failed", cleanup="retained", retained=[{"role": "desktop", "pid": 123, "signature": "birth", "signature_tz": "UTC"}])
        value["observations"].update(normal_close_sent=False, desktop_exit=None, display_clean=False)
        result, case, capture, _ = self.execute(value)
        self.assertEqual((result["status"], result["steps"][-1]["id"], result["cleanup"]), ("FAIL", "normal-close-sent", "retained"))
        self.assertEqual(case.retained[0]["pid"], 123)
        capture.assert_called_once()

    def test_missing_display_prerequisites_block_without_a_product_or_inventory_command(self):
        result, _, capture, dispatched = self.execute(missing=True)
        self.assertEqual((result["status"], result["reason"]), ("BLOCKED", "display"))
        capture.assert_not_called()
        dispatched.assert_not_called()

    def test_missing_driver_result_fails_and_keeps_cleanup_unverified(self):
        result, case, capture, _ = self.execute(omit=True)
        self.assertEqual((result["status"], result["steps"][-1]["id"], result["cleanup"]), ("FAIL", "display-result-valid", "retained"))
        self.assertTrue(case.retained)
        capture.assert_called_once()

    def test_storage_change_fails_the_case_and_holds_ownership(self):
        result, case, _, _ = self.execute(after={"valid": True, "devices": ["initial", "new"], "mounts": ["initial"]})
        self.assertEqual((result["status"], result["steps"][-1]["id"], result["cleanup"]), ("FAIL", "storage-unchanged", "retained"))
        self.assertEqual(case.retained[0]["kind"], "desktop-storage-inventory")

    def test_native_inventory_preparation_uses_the_frozen_tool_archive(self):
        case = self.case()
        log = self.root / "preparation-output.json"
        atomic_json(log, {"schema": 1, "ready": True, "binfmt_automount": False, "binfmt_status": None})
        with patch.object(case, "operation", return_value={"log": str(log), "status": "completed", "exit": 0}) as operation:
            prepare_linux_inventory(case, self.inputs, self.inputs.environment)
        argv = operation.call_args.args[1]
        self.assertEqual(argv[:4], [self.inputs.tools["python"], "-I", "-B", "-c"])
        self.assertEqual(argv[-1], str(self.inputs.tools_archive))
        self.assertIn("linux_desktop_ready", argv[-2])

    def test_ready_payload_cannot_hide_a_failed_native_preparation_command(self):
        case = self.case()
        log = self.root / "preparation-output.json"
        atomic_json(log, {"schema": 1, "ready": True, "binfmt_automount": True, "binfmt_status": "enabled"})
        with patch.object(case, "operation", return_value={"log": str(log), "status": "completed", "exit": 5}):
            result = case.run(lambda current: prepare_linux_inventory(current, self.inputs, self.inputs.environment))
        self.assertEqual((result["status"], result["reason"], result["steps"]), ("BLOCKED", "setup", []))
