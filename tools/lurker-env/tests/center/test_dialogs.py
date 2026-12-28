import asyncio
from unittest.mock import Mock

import pytest
from textual.app import App
from textual.widgets import Checkbox, Input, Select, Static

from lurker_center.tui.appearance import PALETTES, preference_path, preferred, save_theme, themes
from lurker_center.tui.dialogs import Confirm, HostEditor, RunDialog, ThemePicker


class DialogApp(App):
    def on_mount(self):
        for theme in themes():
            self.register_theme(theme)
        self.theme = "lurker-material-dark"


def test_theme_picker_and_private_preference(workspace):
    assert preferred(workspace.path) == "material-dark"
    for name in PALETTES:
        save_theme(workspace.path, name)
        assert preferred(workspace.path) == name
    with pytest.raises(ValueError):
        save_theme(workspace.path, "unknown")
    path = preference_path(workspace.path)
    assert path.stat().st_mode & 0o777 == 0o600
    path.write_text("no such theme")
    assert preferred(workspace.path) == "material-dark"

    async def exercise():
        app = DialogApp()
        result = []
        async with app.run_test() as pilot:
            await app.push_screen(ThemePicker("material-dark"), result.append)
            await pilot.press("down", "enter")
            await pilot.pause()
            assert result == ["monokai-light"]

    asyncio.run(exercise())


def test_keyboard_host_editor_and_confirmation(workspace):
    async def exercise():
        app = DialogApp()
        saved = []
        async with app.run_test(size=(80, 24)) as pilot:
            dialog = HostEditor(workspace, workspace.snapshot())
            await app.push_screen(dialog, saved.append)
            await pilot.press(*"extra", "enter")
            assert "platform" in str(dialog.query_one("#form-error", Static).content)
            dialog.query_one("#platform", Select).value = "debian"
            dialog.query_one("#ssh", Input).value = "third.test"
            dialog.query_one("#port", Input).value = "2201"
            await pilot.pause()
            await pilot.click("#submit")
            await pilot.pause()
            assert saved == ["extra"]
            added = workspace.hosts()[-1]
            assert added["id"] == "extra" and added["port"] == 2201
            await app.push_screen(HostEditor(workspace, workspace.snapshot(), added))
            await pilot.pause()
            assert app.focused.id == "ssh"
            await pilot.press("escape")
            callback = Mock()
            await app.push_screen(Confirm("Remove host?", "extra", "Remove", callback, danger=True))
            await pilot.press("escape")
            callback.assert_not_called()

    asyncio.run(exercise())


def test_run_dialog_uses_explicit_selection_and_pinned_revision(workspace):
    async def exercise():
        app = DialogApp()
        workspace.submit = Mock(return_value=[{"id": "job-id"}])
        state = workspace.snapshot()
        ids = ["second"]
        results = []
        async with app.run_test(size=(80, 24)) as pilot:
            form = RunDialog(workspace, state, ids)
            await app.push_screen(form, results.append)
            ids.append("first")
            await pilot.pause()
            assert not form.query_one("#upgrade").display
            await pilot.press("enter", "down", "enter")
            assert form.query_one("#kind", Select).value == "ansible"
            assert form.query_one("#upgrade").display
            await pilot.click("#upgrade")
            assert form.query_one("#upgrade", Checkbox).value
            await pilot.click("#submit")
            await pilot.pause()
            workspace.submit.assert_called_once_with(
                "ansible", ["second"], upgrade=True, expected=state["revision"]
            )
            assert results == ["job-id"]

    asyncio.run(exercise())
