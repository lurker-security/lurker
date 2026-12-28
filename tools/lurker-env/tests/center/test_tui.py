import asyncio
from unittest.mock import patch

from conftest import wait_for
from textual.widgets import Button, Input, Select

from lurker_center.jobs import Center
from lurker_center.tui.app import CommandCenter
from lurker_center.tui.appearance import PALETTES, preferred
from lurker_center.tui.dialogs import Confirm, HostEditor, Info, RunDialog, ThemePicker
from lurker_env.environment.cli import main


def test_terminal_client_cli_uses_requested_site_and_revision(workspace):
    with patch.object(CommandCenter, "run", autospec=True) as run:
        assert main(["tui", "--config", str(workspace.path), "--commit", "branch"]) == 0
        app = run.call_args.args[0]
        assert app.center.path == workspace.path and app.center.commit == "branch"


def test_terminal_controls_fit_longer_labels_after_mount(workspace):
    async def exercise():
        app = CommandCenter(workspace)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            labels = {
                "run_selected": "Run job (11)",
                "pause": "Resume",
                "retry": "Reconnect",
                "expand": "Restore",
                "appearance": "Solarized Light",
            }
            for name, label in labels.items():
                app.query_one("#" + name, Button).label = label
            await pilot.pause()
            for name, label in labels.items():
                button = app.query_one("#" + name, Button)
                assert label in button.render_line(0).text
                assert button.region.right <= 80

    asyncio.run(exercise())


def test_terminal_ssh_editor_and_theme_selection(tmp_path):
    center = Center(tmp_path / "site.toml")

    async def exercise():
        app = CommandCenter(center)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            assert not center.path.exists()
            assert app.hosts.option_count == 0
            assert "add your first SSH host" in app.transcript.lines[0]
            await pilot.press("n")
            assert isinstance(app.screen, HostEditor)
            await pilot.press(*"new")
            app.screen.query_one("#platform", Select).value = "debian"
            app.screen.query_one("#ssh", Input).value = "host.test"
            await pilot.click("#submit")
            await pilot.pause()
            assert app.hosts.current_name == "new"
            await pilot.press("e")
            assert app.focused.id == "ssh"
            app.focused.value = "new-host.test"
            await pilot.press("enter")
            await pilot.pause()
            assert center.hosts()[0]["ssh"] == "new-host.test"
            await pilot.press("delete")
            assert isinstance(app.screen, Confirm)
            await pilot.click("#submit")
            await pilot.pause()
            assert app.hosts.option_count == 0
            await pilot.press("t")
            assert isinstance(app.screen, ThemePicker)
            await pilot.press("end", "enter")
            await pilot.pause()
            assert preferred(center.path) == "solarized-dark" and app.theme == "lurker-solarized-dark"
            for key in PALETTES:
                assert app.get_theme("lurker-" + key).primary == PALETTES[key]["accent"]
            await pilot.press("question_mark")
            assert isinstance(app.screen, Info)
            await pilot.press("escape", "q")

    asyncio.run(exercise())


def test_terminal_run_control_retry_and_refresh_from_a_second_client(workspace, tmp_path):
    (tmp_path / "hold").touch()
    (tmp_path / "offline").touch()

    async def exercise():
        app = CommandCenter(workspace)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("space")
            assert app.hosts.selected == ["first"]
            await pilot.press("a", "r")
            assert isinstance(app.screen, RunDialog)
            assert app.screen.targets == ["first", "second"]
            await pilot.click("#submit")
            await pilot.pause()
            assert app.jobs.row_count == 2
            assert not app.hosts.selected
            first, second = app.jobs.ids
            await pilot.press("down", "p")
            assert app.jobs.current_job["status"] == "paused"
            await pilot.press("b")
            assert isinstance(app.screen, Confirm)
            await pilot.click("#submit")
            await pilot.pause()
            assert app.jobs.current_job["status"] == "aborted"
            await asyncio.to_thread(wait_for, workspace, first, "blocked")
            await app.action_reload()
            await pilot.press("up", "i")
            assert isinstance(app.screen, Info)
            assert "fixture offline" in app.screen.body
            await pilot.press("escape", "y")
            await pilot.click("#submit")
            await pilot.pause()
            retry = app.jobs.current_job
            assert retry["retry_of"] == first
            await asyncio.to_thread(wait_for, workspace, retry["id"], "blocked")
            await app.action_reload()
            await pilot.press("l")
            assert app.expanded and app.focused is app.transcript
            await pilot.press("escape", "f", "f")
            assert app.jobs.filter_name == "Needs attention" and app.jobs.row_count == 2
            await pilot.resize_terminal(132, 42)
            await pilot.pause()
            assert app.jobs.current_job["id"] == retry["id"]
            assert not app.query_one("#retry", Button).disabled
            other = Center(workspace.path)
            other.update_host("remove", "first")
            await app.poll_center()
            assert app.hosts.option_count == 1 and app.jobs.row_count == 2
            assert other.snapshot()["jobs"][-1]["id"] == second
            assert not app.jobs.show_horizontal_scrollbar

    asyncio.run(exercise())


def test_unknown_worker_offers_reconnect_without_replaying_a_failed_setup(workspace):
    with patch("lurker_center.jobs.spawn", side_effect=OSError("fixture")):
        (job,) = workspace.submit("setup", ["first"])
    state = workspace.snapshot()
    state["jobs"][0].update(can_reconnect=True, lock_retained=True, status="interrupted")

    async def exercise():
        with (
            patch.object(workspace, "snapshot", return_value=state),
            patch.object(workspace, "control", return_value=job) as control,
        ):
            app = CommandCenter(workspace)
            async with app.run_test() as pilot:
                assert str(app.query_one("#retry", Button).label) == "Reconnect"
                await pilot.press("y")
                assert isinstance(app.screen, Confirm)
                assert app.screen.submit_label == "Reconnect"
                await pilot.click("#submit")
                await pilot.pause()
                control.assert_called_once_with(job["id"], "reconnect")

    asyncio.run(exercise())
