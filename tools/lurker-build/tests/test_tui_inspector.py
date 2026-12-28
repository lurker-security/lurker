import unittest
from unittest.mock import Mock

from textual.app import App
from textual.widgets import Button, Log, Select

from lurker_build.tui import themes
from lurker_build.tui.inspector import Inspector


def job(status="RUNNING", actions=("pause", "abort")):
    return {
        "id": "build-first:debian",
        "host": "debian",
        "kind": "build",
        "commit": "a" * 40,
        "ssh": "host",
        "version": "1.2.3",
        "created": "2026-01-01T00:00:00Z",
        "status": status,
        "actions": actions,
        "current": 2,
        "total": 5,
        "detail": "Compiling",
        "package": "",
        "problem": "",
        "retry_of": None,
    }


class InspectorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.app = App()
        themes.register(self.app)
        self.app.theme = themes.DEFAULT
        self.current = job()
        self.center = Mock()
        self.center.snapshot.return_value = {"jobs": [self.current]}
        self.center.logs.side_effect = lambda identifier, name, before: {
            "files": ["host.log", "compiler.txt"],
            "name": name,
            "size": 10000,
            "start": 0 if before else 1200,
            "text": f"{name} output\n" * 250 + ("First page" if before else "Latest output"),
        }

    async def test_log_switching_manual_scroll_and_page_navigation(self):
        async with self.app.run_test() as pilot:
            screen = Inspector(self.center, self.current)
            await self.app.push_screen(screen)
            await pilot.pause()
            output = screen.query_one(Log)
            self.assertTrue(output.is_vertical_scroll_end)
            for size in ((120, 36), (80, 24)):
                await pilot.resize_terminal(*size)
                await pilot.pause()
                self.assertTrue(output.is_vertical_scroll_end)
            screen.query_one(Select).value = "compiler.txt"
            await pilot.pause()
            self.assertIn("compiler.txt output", output.lines)
            self.assertTrue(output.is_vertical_scroll_end)
            output.scroll_home(animate=False, immediate=True)
            self.center.logs.reset_mock()
            await screen.poll_job()
            self.center.logs.assert_not_called()
            await pilot.click("#earlier")
            await pilot.pause()
            self.assertIn("First page", output.lines)
            self.assertEqual(output.scroll_y, 0)
            self.center.logs.assert_called_with(self.current["id"], "compiler.txt", 1200)
            await pilot.click("#later")
            await pilot.pause()
            self.assertIn("Latest output", output.lines)
            self.assertTrue(output.is_vertical_scroll_end)

    async def test_live_controls_and_abort_confirmation(self):
        async with self.app.run_test() as pilot:
            screen = Inspector(self.center, self.current)
            await self.app.push_screen(screen)
            self.center.snapshot.return_value = {"jobs": [job("PAUSED", ["resume", "abort"])]}
            await pilot.click("#job-pause")
            await pilot.pause()
            self.center.action.assert_called_with(self.current["id"], "pause")
            self.assertTrue(screen.query_one("#job-resume", Button).display)
            await pilot.press("p")
            await pilot.pause()
            self.center.action.assert_called_with(self.current["id"], "resume")
            await pilot.press("x", "escape")
            self.assertEqual(self.center.action.call_count, 2)
            await pilot.click("#job-abort")
            await pilot.click("#confirm")
            await pilot.pause()
            self.center.action.assert_called_with(self.current["id"], "abort")

    async def test_retry_switches_to_new_job_and_resets_log_selection(self):
        self.current = job("FAIL", ["retry"])
        retry = job() | {"id": "build-new:debian", "retry_of": self.current["id"]}
        self.center.action.return_value = "build-new"
        self.center.snapshot.return_value = {"jobs": [self.current, retry]}
        async with self.app.run_test() as pilot:
            screen = Inspector(self.center, self.current)
            await self.app.push_screen(screen)
            screen.query_one(Select).value = "compiler.txt"
            await pilot.pause()
            await pilot.click("#job-retry")
            await pilot.pause()
            self.center.action.assert_called_once_with(self.current["id"], "retry")
            self.assertEqual(screen.job, retry)
            self.assertEqual(screen.query_one(Select).value, "host.log")
            self.center.logs.assert_called_with(retry["id"], "host.log", None)
