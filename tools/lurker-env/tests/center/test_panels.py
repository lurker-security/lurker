import asyncio
from unittest.mock import patch

from textual.app import App

from lurker_center.details import job_details
from lurker_center.jobs import CHUNK, operation_root
from lurker_center.tui.appearance import PALETTES
from lurker_center.tui.panels import HostPicker, JobGrid, Transcript


class Panels(App):
    def __init__(self, workspace):
        super().__init__()
        self.hosts = HostPicker()
        self.table = JobGrid()
        self.transcript = Transcript(workspace)

    def compose(self):
        yield self.hosts
        yield self.table
        yield self.transcript


def test_panels_keep_job_focus_and_do_not_reselect_busy_hosts(workspace):
    async def exercise():
        app = Panels(workspace)
        async with app.run_test(size=(100, 32)) as pilot:
            state = workspace.snapshot()
            app.hosts.reload(state)
            app.hosts.toggle_available()
            assert app.hosts.selected == ["first", "second"]
            with patch("lurker_center.jobs.spawn", side_effect=OSError("launch failed")):
                first, second = workspace.submit("doctor", "all")
                retry = workspace.control(first["id"], "retry")
            second.update(status="running", detail="Inspecting [host]", current=2, total=3)
            state["jobs"] = [first, second]
            app.hosts.reload(state)
            assert app.hosts.selected == ["first"]
            app.hosts.toggle_available()
            assert app.hosts.selected == []
            table = app.table
            palette = PALETTES["monokai-light"]
            table.reload(state, palette)
            table.move_cursor(row=1)
            await pilot.pause()
            assert table.current_job == second
            state["jobs"] = [retry, first, second]
            table.reload(state, palette)
            await pilot.pause()
            assert table.current_job == second and table.cursor_row == 2
            assert "2/3" in str(table.get_cell(second["id"], "Progress"))
            table.next_filter()
            table.reload(state, palette)
            assert table.current_job == second and table.row_count == 1
            table.next_filter()
            table.reload(state, palette)
            assert table.current_job == retry and table.row_count == 2
            assert first["id"] in job_details(retry)
            assert "Inspecting [host]" in job_details(second)

    asyncio.run(exercise())


def test_log_pages_are_literal_and_selection_discards_the_previous_job(workspace):
    async def exercise():
        app = Panels(workspace)
        async with app.run_test() as pilot:
            with patch("lurker_center.jobs.spawn", side_effect=OSError("launch failed")):
                first, second = workspace.submit("doctor", "all")
            log = app.transcript
            log.show_job(None, empty="No jobs")
            assert log.lines == ["No jobs"]
            path = operation_root(workspace.site(), first) / "process.log"
            path.parent.mkdir(parents=True)
            path.write_text("early\n" + "output\n" * (CHUNK // 7) + "[link]literal[/link]")
            log.show_job(first)
            await pilot.pause()
            assert log.lines[-1] == "[link]literal[/link]"
            assert log.page["start"] > 0
            log.navigate(first, "earlier")
            await pilot.pause()
            assert log.lines[0] == "early" and not log.following
            log.navigate(first, "later")
            await pilot.pause()
            assert log.lines[-1] == "[link]literal[/link]"
            log.show_job(second)
            await pilot.pause()
            assert log.lines == ["No output was recorded."]

    asyncio.run(exercise())
