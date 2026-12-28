"""Live assignment inspection with bounded logs and acknowledged controls."""

import asyncio
from typing import ClassVar

from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Log, Select, Static

from ..common.console import clean
from .dialogs import ERRORS, Confirm
from .themes import PALETTES

ACTIONS = {"pause": "Pause", "resume": "Resume", "abort": "Abort", "retry": "Retry job", "collect": "Collect"}
TONES = {
    "PASS": "good",
    "FAIL": "bad",
    "ERROR": "bad",
    "BLOCKED": "warn",
    "INTERRUPTED": "warn",
    "PAUSED": "warn",
    "PAUSING": "warn",
    "QUEUED": "muted",
    "ABORTED": "muted",
}


def status_text(job, theme):
    status = job["status"]
    return Text(status, style=PALETTES[theme][TONES.get(status, "accent")], no_wrap=True)


def progress_text(job):
    current, total = job["current"], job["total"]
    if not total or current is None:
        return "—"
    done = 8 * current // total
    return f"{'━' * done}{'─' * (8 - done)} {current}/{total}"


class Inspector(ModalScreen):
    BINDINGS: ClassVar = [
        ("escape", "close_job", "Close"),
        ("p", "toggle", "Pause or resume"),
        ("x", "request('abort')", "Abort"),
        ("r", "request('retry')", "Retry"),
        ("c", "request('collect')", "Collect"),
        ("f", "tail", "Latest"),
    ]
    DEFAULT_CSS = """
    Inspector {align: center middle; background: $background 70%;}
    Inspector > #inspector {
        width: 96%; height: 94%; padding: 0 1; border: round $primary; background: $surface;
    }
    Inspector Horizontal {height: 1;}
    Inspector #job-name {width: 1fr; color: $primary; text-style: bold;}
    Inspector #job-id, Inspector #job-meta {color: $muted; height: 1;}
    Inspector #job-progress {width: 1fr;}
    Inspector #job-status {width: 13;}
    Inspector #job-problem {max-height: 3; color: $error;}
    Inspector #job-actions {margin: 1 0;}
    Inspector #job-tools {margin-bottom: 1;}
    Inspector #job-file {width: 1fr; margin-right: 1;}
    Inspector Button {min-width: 9; margin-left: 1;}
    Inspector #job-log {height: 1fr; background: $log; color: $text; padding: 0 1; scrollbar-size: 1 1;}
    Inspector #job-note {color: $muted; height: auto; max-height: 2;}
    Inspector #job-note.failed {color: $error;}
    """

    def __init__(self, center, job):
        super().__init__()
        self.center, self.job = center, job
        self.files = ["host.log"]
        self.file = "host.log"
        self.offsets = []
        self.page = None
        self.pending = False
        self.offline = False
        self.fetching = False

    def compose(self) -> ComposeResult:
        with Vertical(id="inspector"):
            with Horizontal():
                yield Static(id="job-name", markup=False)
                yield Button("Esc Close", id="close-job", compact=True)
            yield Static(id="job-id", markup=False)
            yield Static(id="job-meta", markup=False)
            with Horizontal(id="job-actions"):
                yield Static(id="job-status")
                yield Static(id="job-progress", markup=False)
                for action, label in ACTIONS.items():
                    yield Button(
                        label,
                        id="job-" + action,
                        compact=True,
                        variant="error" if action == "abort" else "primary",
                    )
            yield Static(id="job-problem", markup=False)
            with Horizontal(id="job-tools"):
                yield Select(
                    [("host.log", "host.log")],
                    id="job-file",
                    compact=True,
                    allow_blank=False,
                    value="host.log",
                )
                yield Button("Earlier", id="earlier", compact=True, disabled=True)
                yield Button("Later", id="later", compact=True, disabled=True)
                yield Button("Latest", id="latest", compact=True)
            yield Log(id="job-log", highlight=False, auto_scroll=False)
            yield Static(id="job-note", markup=False)

    async def on_mount(self):
        self.query_one(Log).focus()
        self.display_job()
        await self.load_page()
        self.set_interval(2, self.poll_job)

    def display_job(self):
        job = self.job
        self.query_one("#job-name", Static).update(
            f"{job['host']}  ·  {job['kind'].title()}  ·  {job['ssh']}  ·  {job['commit'][:10]}"
        )
        self.query_one("#job-id", Static).update(job["id"])
        self.query_one("#job-meta", Static).update(
            f"v{job['version']}   Started {job['created']}" + ("   Retry" if job["retry_of"] else "")
        )
        self.query_one("#job-status", Static).update(status_text(job, self.app.theme))
        self.query_one("#job-progress", Static).update(progress_text(job))
        problem = self.query_one("#job-problem", Static)
        problem.update(job["problem"])
        problem.display = bool(job["problem"])
        for action in ACTIONS:
            button = self.query_one("#job-" + action, Button)
            button.display = action in job["actions"]
            button.disabled = self.pending or self.offline
        if not self.offline:
            self.note("Sending request…" if self.pending else job["package"] or job["detail"])

    def note(self, text, *, error=False):
        label = self.query_one("#job-note", Static)
        label.set_class(error, "failed")
        label.update(clean(text))

    async def poll_job(self):
        if self.app.screen is not self or self.pending or self.fetching:
            return
        try:
            snapshot = await asyncio.to_thread(self.center.snapshot)
            job = next((job for job in snapshot["jobs"] if job["id"] == self.job["id"]), None)
            if not job:
                raise ValueError("This job is no longer available")
        except ERRORS as error:
            self.offline = True
            self.display_job()
            self.note(error, error=True)
            return
        self.offline = False
        self.job = job
        self.display_job()
        if self.page is None or (not self.offsets and self.query_one(Log).is_vertical_scroll_end):
            await self.load_page()

    async def load_page(self):
        if self.fetching:
            return
        self.fetching = True
        try:
            before = self.offsets[-1] if self.offsets else None
            page = await asyncio.to_thread(self.center.logs, self.job["id"], self.file, before)
            if self.page == page:
                return
            self.page = page
            if self.files != page["files"]:
                self.files = page["files"]
                selector = self.query_one(Select)
                with selector.prevent(Select.Changed):
                    selector.set_options((file, file) for file in self.files)
                    selector.value = self.file
            output = self.query_one(Log)
            output.clear()
            output.write_lines([page["text"] or "Waiting for log output…"], scroll_end=False)
            # Keep the tail in view through the initial layout and later resizes.
            # Textual releases the anchor when the user scrolls away.
            output.anchor(not self.offsets)
            if self.offsets:
                output.scroll_home(animate=False)
            self.query_one("#earlier", Button).disabled = not page["start"]
            self.query_one("#later", Button).disabled = not self.offsets
        except ERRORS as error:
            self.note(error, error=True)
        finally:
            self.fetching = False

    async def on_select_changed(self, event: Select.Changed):
        if event.value in self.files and event.value != self.file:
            self.file = event.value
            await self.action_tail()

    async def action_tail(self):
        self.offsets = []
        self.page = None
        await self.load_page()
        self.query_one(Log).focus()

    def action_close_job(self):
        self.dismiss()

    def action_toggle(self):
        self.action_request("resume" if "resume" in self.job["actions"] else "pause")

    def action_request(self, action):
        if self.pending or self.offline or action not in self.job["actions"]:
            return
        if action == "abort":
            self.app.push_screen(
                Confirm(
                    f"Abort {self.job['host']} job?",
                    f"This stops the job on {self.job['ssh']}. Other hosts will continue.",
                    "Abort job",
                ),
                lambda ok: self.send("abort") if ok else None,
            )
        else:
            self.send(action)

    @work
    async def send(self, action):
        if self.pending:
            return
        self.pending = True
        self.display_job()
        try:
            operation = await asyncio.to_thread(self.center.action, self.job["id"], action)
            if action == "retry":
                self.job = self.job | {"id": operation + ":" + self.job["host"]}
                self.file = "host.log"
                self.query_one(Select).value = self.file
                self.page = None
                self.offsets = []
                self.query_one(Log).clear()
        except ERRORS as error:
            self.note(error, error=True)
            return
        finally:
            self.pending = False
            for name in ACTIONS:
                self.query_one("#job-" + name, Button).disabled = self.offline
        await self.poll_job()

    async def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        name = event.button.id
        if name == "close-job":
            self.action_close_job()
        elif name == "latest":
            await self.action_tail()
        elif name == "earlier" and self.page and self.page["start"]:
            self.offsets.append(self.page["start"])
            await self.load_page()
        elif name == "later" and self.offsets:
            self.offsets.pop()
            await self.load_page()
        elif name.startswith("job-"):
            self.action_request(name.removeprefix("job-"))
