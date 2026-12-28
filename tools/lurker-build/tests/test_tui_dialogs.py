import tempfile
import unittest
from pathlib import Path

from textual.app import App
from textual.widgets import Input, Select, Static

from lurker_build.center.service import CommandCenter
from lurker_build.tui import themes
from lurker_build.tui.dialogs import Confirm, HostEditor


class DialogTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.root / "site.toml"
        self.config.write_text(
            f'output_root = "{self.root}/data"\nparallel_hosts = 1\n[defaults]\nbuild_jobs=2\n[hosts]\n'
        )
        self.center = CommandCenter(self.config)
        self.app = App()
        themes.register(self.app)
        self.app.theme = themes.DEFAULT

    async def test_add_edit_validate_and_cancel(self):
        async with self.app.run_test(size=(80, 24)) as pilot:
            form = HostEditor(self.center, self.center.snapshot())
            await self.app.push_screen(form)
            await pilot.click("#save")
            self.assertIn("SSH alias", str(form.query_one("#dialog-error", Static).content))
            form.query_one("#platform", Select).value = "macos"
            await pilot.pause()
            self.assertTrue(form.query_one("#workspace", Input).value.startswith("/opt/"))
            await pilot.click("#ssh")
            await pilot.press("m", "a", "c", "ctrl+s")
            await pilot.pause()
            data = self.center.snapshot()
            self.assertEqual(data["hosts"][0]["ssh"], "mac")
            self.assertEqual(data["hosts"][0]["id"], "macos")
            edit = HostEditor(self.center, data, data["hosts"][0])
            await self.app.push_screen(edit)
            self.assertTrue(edit.query_one("#platform", Select).disabled)
            edit.query_one("#port", Input).value = "2222"
            await pilot.click("#save")
            await pilot.pause()
            current = self.center.snapshot()
            self.assertEqual(current["hosts"][0]["port"], 2222)
            await self.app.push_screen(HostEditor(self.center, current))
            await pilot.press("escape")
            self.assertEqual(self.center.snapshot(), current)

    async def test_stale_submit_never_overwrites_the_other_client(self):
        async with self.app.run_test() as pilot:
            form = HostEditor(self.center, self.center.snapshot())
            await self.app.push_screen(form)
            self.center.edit("add", "macos", {"ssh": "mac"})
            form.query_one("#ssh", Input).value = "new"
            await pilot.click("#save")
            self.assertIn("changed", str(form.query_one("#dialog-error", Static).content))
            self.assertEqual(len(self.center.snapshot()["hosts"]), 1)

    async def test_destructive_prompt_defaults_to_cancel(self):
        async with self.app.run_test() as pilot:
            outcomes = []
            await self.app.push_screen(Confirm("Remove?", "Continue?", "Remove"), outcomes.append)
            await pilot.press("enter")
            await pilot.pause()
            self.assertEqual(outcomes, [False])
            await self.app.push_screen(Confirm("Remove?", "Continue?", "Remove"), outcomes.append)
            await pilot.click("#confirm")
            await pilot.pause()
            self.assertEqual(outcomes, [False, True])
