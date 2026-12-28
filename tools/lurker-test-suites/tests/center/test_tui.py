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
