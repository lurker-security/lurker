import asyncio
from unittest.mock import patch

from lurker_lab.suites.cli import main
from lurker_test_suites.center import Center
from lurker_test_suites.tui.app import THEMES, Console
from lurker_test_suites.tui.widgets import Table
from textual.widgets import Select


def test_terminal_loads_the_same_history_and_remembers_themes(lab, run):
    async def check():
        app = Console(Center(lab.path))
        async with app.run_test(size=(80, 24)) as pilot:
            jobs = app.query_one("#jobs", Table)
            assert jobs.row_count == 2 and jobs.current() == run.id + ".debian"
            await pilot.press("down", "f5")
            await pilot.pause()
            assert jobs.current() == run.id + ".ubuntu"
            await pilot.press("f4")
            picker = app.query_one("#theme", Select)
            assert picker.expanded
            await pilot.press("escape")
            for key in THEMES:
                picker.value = key
                await pilot.pause()
                assert app.theme == "lts-" + key
        assert Console(Center(lab.path)).palette == "solarized-light"

    asyncio.run(check())


def test_terminal_launcher(lab):
    with patch.object(Console, "run") as launch:
        assert main(["tui", "--config", str(lab.path), "--theme", "monokai-light"]) == 0
        assert main(["tui", "--config", str(lab.path), "--theme", "unknown"]) == 64
        launch.assert_called_once()


def test_host_editor_adds_updates_and_confirms_removal(lab):
    from textual.widgets import Input

    async def check():
        center = Center(lab.path)
        app = Console(center)
        async with app.run_test(size=(85, 27)) as pilot:
            await pilot.press("f3", "a")
            form = app.screen
            form.query_one("#host-id", Input).value = "ci-box"
            form.query_one("#target", Select).value = "ubuntu"
            form.query_one("#ssh", Input).value = "qa-ci"
            form.query_one("#remote-path", Input).value = "~/test"
            await pilot.click("#save")
            await pilot.pause()
            assert center.site().hosts["ci-box"].ssh == "qa-ci"
            assert app.screen.query_one("#inventory", Table).current() == "ci-box"
            await pilot.press("enter")
            app.screen.query_one("#ssh", Input).value = "qa-2"
            await pilot.click("#save")
            await pilot.pause()
            assert center.site().hosts["ci-box"].ssh == "qa-2"
            await pilot.press("d", "escape")
            assert "ci-box" in center.site().hosts
            await pilot.press("d")
            await pilot.click("#save")
            await pilot.pause()
            assert "ci-box" not in center.site().hosts
            await pilot.press("escape")
            assert app.screen is app.home_screen

    asyncio.run(check())


def test_launch_requires_review_and_submits_one_selected_host(lab):
    from lurker_test_suites.tui.launch import Review
    from release_fixture import BUILD
    from textual.widgets import Button, SelectionList

    async def check():
        center = Center(lab.path)
        app = Console(center)
        with patch.object(center, "submit", return_value=[{"id": "new"}]) as submit:
            async with app.run_test(size=(90, 28)) as pilot:
                app.query_one("#campaign", Select).value = "files"
                await pilot.click("#choose")
                await pilot.click("#clear")
                await pilot.click("#apply")
                await pilot.pause()
                assert app.query_one("#run", Button).disabled
                await pilot.click("#choose")
                app.screen.query_one(SelectionList).select("ubuntu")
                await pilot.click("#apply")
                await pilot.press("ctrl+r")
                assert isinstance(app.screen, Review)
                assert app.screen.selection["hosts"] == ["ubuntu"]
                await pilot.press("escape")
                submit.assert_not_called()
                await pilot.click("#run")
                await pilot.click("#start")
                await pilot.pause()
                submit.assert_called_once_with(
                    build=BUILD,
                    campaign="files",
                    hosts=["ubuntu"],
                    matrix=None,
                    expected=center.overview()["revision"],
                )
                assert app.screen is app.home_screen

    asyncio.run(check())


def test_keyboard_matrix_preserves_exact_host_cells_through_filter_and_review(lab):
    from lurker_test_suites.tui.launch import Review
    from lurker_test_suites.tui.matrix import Matrix
    from textual.widgets import Input

    async def check():
        center = Center(lab.path)
        app = Console(center)
        with patch.object(center, "submit", return_value=[{"id": "first"}, {"id": "second"}]) as submit:
            async with app.run_test(size=(95, 28)) as pilot:
                await pilot.press("f2")
                await app.workers.wait_for_complete()
                matrix = app.screen
                assert isinstance(matrix, Matrix)
                table = matrix.query_one("#matrix", Table)
                assert table.row_count > 100
                first = table.current()
                await pilot.press("space", "down", "right", "enter")
                second = table.current()
                expected = {("debian", first), ("ubuntu", second)}
                assert first != second and matrix.marks == expected
                await pilot.press("slash")
                field = matrix.query_one("#filter", Input)
                field.value = "E01"
                await pilot.press("enter")
                assert table.current().startswith("E01/")
                await pilot.press("r")
                assert matrix.marks == expected | {(host, table.current()) for host in lab.hosts}
                await pilot.press("r", "c")
                assert len(matrix.marks) == 2 + table.row_count
                await pilot.press("c")
                assert matrix.marks == expected
                await pilot.press("ctrl+r")
                assert isinstance(app.screen, Review)
                await pilot.click("#start")
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert submit.call_args.kwargs["matrix"] == {"debian": [first], "ubuntu": [second]}
                assert app.screen is app.home_screen

    asyncio.run(check())


def test_matrix_excludes_unavailable_and_site_excluded_cells(lab):
    async def check():
        center = Center(lab.path)
        app = Console(center)
        rows = [
            {"variant": "E01/example", "cells": {"debian": {"excluded": "Unsupported"}}, "label": "Example"},
            {"variant": "E02/example", "cells": {"ubuntu": {"excluded": ""}}, "label": "Supported"},
        ]
        with patch.object(center, "matrix", return_value=rows):
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.press("f2")
                await app.workers.wait_for_complete()
                await pilot.press("space", "right", "space")
                assert not app.screen.marks
                await pilot.press("a")
                assert app.screen.marks == {("ubuntu", "E02/example")}
                await pilot.click("#reset")
                assert not app.screen.marks

    asyncio.run(check())


def test_inspector_controls_and_abort_confirmation(lab, run):
    import os

    from lurker_test_suites.tui.inspector import Confirm, Inspector

    async def check():
        center = Center(lab.path)
        app = Console(center)
        async with app.run_test(size=(90, 26)) as pilot:
            await pilot.press("enter")
            screen = app.screen
            assert isinstance(screen, Inspector) and screen.job["host"] == "debian"
            for key, status in (("p", "pausing"), ("p", "queued")):
                await pilot.press(key)
                await app.workers.wait_for_complete()
                assert center.detail(screen.identifier)["status"] == status
                assert screen.job["status"] == status
            await pilot.press("a")
            assert isinstance(app.screen, Confirm)
            await pilot.press("escape")
            assert screen.job["status"] == "queued"
            await pilot.press("a")
            await pilot.click("#confirm")
            await app.workers.wait_for_complete()
            assert screen.job["status"] == "aborting"
            assert center.detail(run.id + ".ubuntu")["status"] == "queued"

    lease = run.acquire()
    try:
        asyncio.run(check())
    finally:
        os.close(lease)


def test_terminal_reviews_case_output_then_opens_new_retry(lab, run):
    from lurker_test_suites.tui.inspector import CaseLog, Confirm
    from textual.widgets import RichLog

    async def check():
        center = Center(lab.path)
        failed = run.detail("debian") | {
            "status": "failed",
            "actions": ["retry"],
            "report": "path",
            "cases": [{"id": "S01", "key": "debian/S01", "title": "CLI", "status": "FAIL", "log": "abc"}],
        }
        replacement = run.detail("ubuntu") | {
            "status": "queued",
            "actions": ["pause", "abort"],
            "id": "retry.debian",
        }
        app = Console(center)
        with (
            patch.object(
                center, "detail", side_effect=lambda key: replacement if key == "retry.debian" else failed
            ),
            patch.object(
                center, "case_log", side_effect=["debian/S01\noutput", "updated", ValueError("changed")]
            ) as case_log,
            patch.object(center, "control", return_value=[replacement]) as control,
        ):
            async with app.run_test(size=(90, 26)) as pilot:
                await pilot.press("enter", "c", "enter")
                await app.workers.wait_for_complete()
                assert isinstance(app.screen, CaseLog)
                case_log.assert_called_once_with(failed["id"], "debian/S01")
                log = app.screen.query_one("#case-log", RichLog)
                assert [line.text for line in log.lines] == ["output"]
                await pilot.press("f5")
                await app.workers.wait_for_complete()
                assert [line.text for line in log.lines] == ["updated"]
                await pilot.click("#refresh-log")
                await app.workers.wait_for_complete()
                assert not log.lines
                await pilot.press("escape", "r")
                assert isinstance(app.screen, Confirm)
                await pilot.click("#confirm")
                await app.workers.wait_for_complete()
                control.assert_called_once_with(failed["id"], "retry")
                assert app.screen.job["id"] == "retry.debian"

    asyncio.run(check())


def test_terminal_marks_a_verified_host_and_preserves_focus_on_live_updates(lab, run):
    from lurker_test_suites.tui.widgets import status_text
    from textual.widgets import Button

    async def check():
        center = Center(lab.path)
        app = Console(center)
        row = center.detail(run.id + ".debian") | {
            "status": "collecting",
            "host_status": "passed",
            "actions": [],
        }
        with patch.object(center, "detail", return_value=row) as detail:
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.press("enter")
                inspector = app.screen
                assert "Passed · round collecting" in status_text(inspector.job, THEMES[app.palette]).plain
                cancel = inspector.query_one("#cancel", Button)
                cancel.focus()
                await pilot.pause()
                detail.return_value = row | {"updated": "2026-12-28T12:00:00Z"}
                await inspector.sync()
                await pilot.pause()
                assert inspector.focused is cancel
                assert not inspector.query_one("#retry").display

    asyncio.run(check())


def test_first_run_creates_a_private_inventory_and_opens_hosts(tmp_path):
    from lurker_test_suites.tui.dialogs import Inventory, Setup
    from textual.widgets import Input

    async def check():
        center = Center(tmp_path / "conf/site.toml")
        app = Console(center)
        async with app.run_test(size=(80, 24)) as pilot:
            assert isinstance(app.screen, Setup)
            root = app.screen.query_one("#workspace-root", Input)
            assert root.has_focus
            root.value = "relative"
            await pilot.press("enter")
            assert not center.config.exists()
            root.value = str(tmp_path / "work")
            app.screen.query_one("#parallel", Input).value = "3"
            await pilot.click("#create")
            await pilot.pause()
            assert center.config.stat().st_mode & 0o777 == 0o600
            assert center.overview()["parallel_hosts"] == 3
            assert isinstance(app.screen, Inventory)
            assert not center.site().hosts
            await pilot.press("escape")
            assert app.screen is app.home_screen
            assert app.data["hosts"] == []

    asyncio.run(check())


def test_first_run_can_exit_or_load_an_existing_inventory(tmp_path, lab):
    async def check():
        center = Center(tmp_path / "empty-site.toml")
        app = Console(center)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("escape")
        assert not center.config.exists()

        app = Console(center)
        async with app.run_test(size=(80, 24)) as pilot:
            center.config.write_bytes(lab.path.read_bytes())
            await pilot.press("f5")
            await pilot.pause()
            assert app.screen is app.home_screen
            assert app.data["hosts"]
            assert center.config.read_bytes() == lab.path.read_bytes()

    asyncio.run(check())


def test_reserved_host_opens_the_reserving_job_from_inventory(lab, run):
    from lurker_test_suites.tui.dialogs import Inventory
    from lurker_test_suites.tui.inspector import Inspector

    async def check():
        app = Console(Center(lab.path))
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("f3", "e", "d")
            assert isinstance(app.screen, Inventory)
            await pilot.press("enter")
            assert isinstance(app.screen, Inspector)
            assert app.screen.identifier == run.id + ".debian"
            await pilot.press("escape")
            assert isinstance(app.screen, Inventory)

    asyncio.run(check())


def test_terminal_searches_hosts_and_keeps_a_filter_across_refreshes(lab, run):
    from textual.widgets import Input

    async def check():
        app = Console(Center(lab.path))
        async with app.run_test(size=(80, 24)) as pilot:
            jobs = app.query_one("#jobs", Table)
            await pilot.press("slash", "q", "a", "minus", "u", "enter", "f5")
            await pilot.pause()
            assert jobs.has_focus and jobs.row_count == 1
            assert jobs.current() == run.id + ".ubuntu"
            field = app.query_one("#job-search", Input)
            field.value = "Not a match"
            await pilot.pause()
            assert not jobs.row_count
            field.value = "INTERRUPTED"
            await pilot.pause()
            assert jobs.row_count == 2
            await pilot.press("escape")
            assert not field.value and jobs.has_focus

    asyncio.run(check())


def test_interrupted_collection_reviews_the_whole_round(lab, run):
    from lurker_test_suites.tui.inspector import Confirm

    async def check():
        center = Center(lab.path)
        app = Console(center)
        with patch.object(center, "control", return_value=[]) as command:
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.press("enter", "g")
                assert isinstance(app.screen, Confirm)
                assert app.screen.job["round_hosts"] == ["debian", "ubuntu"]
                await pilot.press("escape")
                command.assert_not_called()
                await pilot.press("g")
                await pilot.click("#confirm")
                await app.workers.wait_for_complete()
                command.assert_called_once_with(run.id + ".debian", "collect")

    asyncio.run(check())
