import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from textual.widgets import Button, DataTable, Input, Log, Select

from lurker_build.center.service import CommandCenter
from lurker_build.tui import themes
from lurker_build.tui.app import BuildApp
from lurker_build.tui.dialogs import HostEditor
from lurker_build.tui.inspector import Inspector


class TerminalTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.root / "site.toml"
        self.config.write_text(
            f'output_root = "{self.root}/data"\nparallel_hosts = 1\n[defaults]\nbuild_jobs=2\n[hosts]\n'
        )
        self.center = CommandCenter(self.config)
        self.center.start = Mock(return_value="build-local")
        self.app = BuildApp(self.center)

    def add(self):
        for target in ("debian", "ubuntu", "fedora"):
            self.center.edit("add", target, {"ssh": "builder-" + target})

    async def test_empty_add_edit_remove_and_esc(self):
        async with self.app.run_test() as pilot:
            self.assertTrue(self.app.query_one("#run", Button).disabled)
            await pilot.press("a")
            self.assertIsInstance(self.app.screen, HostEditor)
            await pilot.click("#ssh")
            await pilot.press("h", "o", "s", "t", "ctrl+s")
            await pilot.pause()
            self.assertEqual(self.app.current("host")["ssh"], "host")
            await pilot.press("e")
            self.app.screen.query_one("#port", Input).value = "2222"
            await pilot.click("#save")
            await pilot.pause()
            self.assertEqual(self.app.current("host")["port"], 2222)
            await pilot.press("delete", "escape")
            self.assertEqual(len(self.center.snapshot()["hosts"]), 1)
            await pilot.click("#remove")
            await pilot.click("#confirm")
            await pilot.pause()
            self.assertEqual(self.center.snapshot()["hosts"], [])
            self.assertFalse(self.app.home.query_one("#host-table").display)

    async def test_inventory_read_failure_disables_launch_and_edit_until_refresh(self):
        self.add()
        content = self.config.read_bytes()
        async with self.app.run_test() as pilot:
            self.config.write_text("broken inventory")
            await self.app.action_reload()
            await pilot.press("h", "down", "shift+b", "b", "e", "a", "delete")
            await pilot.pause()
            self.assertIs(self.app.screen, self.app.home)
            self.center.start.assert_not_called()
            self.app.rebuild()
            for action in ("run", "single", "add", "edit", "remove"):
                self.assertTrue(self.app.home.query_one("#" + action, Button).disabled)
            self.config.write_bytes(content)
            await self.app.action_reload()
            await pilot.press("shift+b")
            await pilot.pause()
            self.center.start.assert_called_once()
            self.assertFalse(self.app.home.query_one("#edit", Button).disabled)

    async def test_all_selected_and_specific_host_launch(self):
        self.add()
        version = self.center.snapshot()["config_version"]
        async with self.app.run_test() as pilot:
            await pilot.press("b")
            await pilot.pause()
            self.center.start.assert_called_with(
                ["debian", "ubuntu", "fedora"], "HEAD", "build", expected=version
            )
            await pilot.press("h", "space", "down", "enter")
            await pilot.pause()
            self.assertEqual(self.app.checked, {"debian", "ubuntu"})
            self.app.query_one("#revision", Input).value = "release"
            self.app.query_one("#kind", Select).value = "validate"
            await pilot.click("#run")
            await pilot.pause()
            self.center.start.assert_called_with(
                ["debian", "ubuntu"], "release", "validate", expected=version
            )
            self.assertFalse(self.app.checked)
            self.assertEqual(self.app.focused.id, "host-table")
            await pilot.press("h", "ctrl+end")
            await pilot.click("#single")
            await pilot.pause()
            self.center.start.assert_called_with(["fedora"], "release", "validate", expected=version)
            self.assertEqual(self.center.start.call_count, 3)

    async def test_terminal_uppercase_b_launches_highlighted_host_only(self):
        self.add()
        version = self.center.snapshot()["config_version"]
        async with self.app.run_test() as pilot:
            await pilot.press("h", "space", "down", "B")
            await pilot.pause()
            self.center.start.assert_called_once_with(["ubuntu"], "HEAD", "build", expected=version)

    async def test_theme_shortcut_and_all_palettes_persist(self):
        async with self.app.run_test() as pilot:
            await pilot.press("t")
            picker = self.app.query_one("#palette", Select)
            self.assertTrue(picker.expanded)
            await pilot.press("down", "enter")
            await pilot.pause()
            self.assertNotEqual(self.app.theme, themes.DEFAULT)
            for key in themes.PALETTES:
                picker.value = key
                await pilot.pause()
                self.assertEqual(self.app.theme, key)
                self.assertEqual(themes.saved(self.app.preference), key)

    async def test_retained_selection_through_poll_resize_inspection_and_filters(self):
        self.add()
        operation = {
            "host": "debian",
            "ssh": "host",
            "current": 2,
            "total": 8,
            "kind": "build",
            "created": "2026-01-01T00:00:00Z",
            "commit": "a" * 40,
            "version": "1.2.3",
            "package": "",
            "retry_of": None,
        }
        first = operation | {
            "id": "one:debian",
            "active": True,
            "status": "RUNNING",
            "problem": "",
            "detail": "Build",
            "actions": ["pause", "abort"],
        }
        failed = operation | {
            "id": "two:debian",
            "active": False,
            "status": "FAIL",
            "problem": "failure",
            "detail": "",
            "actions": ["retry"],
        }
        data = self.center.snapshot() | {"jobs": [first, failed]}
        self.center.snapshot = Mock(return_value=data)
        self.center.logs = Mock(
            return_value={"name": "host.log", "files": ["host.log"], "text": "diagnostic", "start": 0}
        )
        async with self.app.run_test(size=(80, 24)) as pilot:
            await pilot.press("j", "down")
            self.assertEqual(self.app.current("job")["id"], failed["id"])
            self.center.snapshot.return_value = data | {
                "jobs": [first | {"id": "three:debian"}, first, failed]
            }
            await self.app.action_reload()
            await pilot.resize_terminal(143, 40)
            await pilot.pause()
            self.assertEqual(self.app.current("job")["id"], failed["id"])
            table = self.app.home.query_one("#job-table", DataTable)
            self.assertEqual(len(table.columns), 6)
            await pilot.press("enter")
            await pilot.pause()
            self.assertIsInstance(self.app.screen, Inspector)
            self.assertIn("diagnostic", self.app.screen.query_one(Log).lines)
            await pilot.press("escape")
            await pilot.click("#active")
            self.assertEqual(table.row_count, 2)
            await pilot.click("#issues")
            self.assertEqual(table.row_count, 1)

    async def test_editing_revision_never_triggers_hotkeys(self):
        self.add()
        async with self.app.run_test() as pilot:
            await pilot.click("#revision")
            self.app.query_one("#revision", Input).value = ""
            await pilot.press("b", "B", "a", "e", "h", "j", "q")
            self.assertEqual(self.app.query_one("#revision", Input).value, "bBaehjq")
            self.center.start.assert_not_called()
