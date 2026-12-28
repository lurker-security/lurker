"""Per-host status, case evidence and cooperative job controls."""

import asyncio
from typing import ClassVar

from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, RichLog, Static

from .dialogs import Popup
from .widgets import ERRORS, THEMES, Table, status_text, text

ACTIONS = {
    "pause": "P Pause",
    "resume": "P Resume",
    "abort": "A Abort",
    "retry": "R Retry",
    "collect": "G Collect",
}


class Confirm(Popup):
    def __init__(self, action, job):
        super().__init__()
        self.control = action
        self.job = job

    def compose(self) -> ComposeResult:
        abort = self.control == "abort"
        title = ("Abort " if abort else "Retry ") + self.job["host"] + "?"
        message = "Create a new job for this host with its original cases and build."
        if self.control == "retry" and self.job.get("build_file"):
            message = "Run the original cases using the saved copy of this package."
        if self.control == "collect":
            title = "Resume collection for the entire round?"
            message = (
                "Unstarted jobs may begin. Hosts in this round include "
                + ", ".join(self.job["round_hosts"])
                + "."
            )
        elif abort:
            message = (
                "Stop this host without launching its peers. Resume collection to verify cleanup."
                if self.job["status"] == "interrupted"
                else "Stop after the active case and keep partial results."
            )
        with VerticalScroll(classes="dialog"):
            yield Static(text(title), classes="heading")
            yield Static(text(message))
            yield Static(text(self.job.get("build_file") or self.job["build"]))
            yield Static("")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel", compact=True)
                yield Button(
                    "Confirm collection" if self.control == "collect" else "Confirm " + self.control,
                    id="confirm",
                    variant="error" if abort else "primary",
                    compact=True,
                )

    @on(Button.Pressed, "#confirm")
    def accept(self):
        self.dismiss(self.control)


class CaseLog(Popup):
    BINDINGS: ClassVar = [("f5", "reload", "Refresh")]

    def __init__(self, job, key):
        super().__init__()
        self.job = job
        self.key = key

    def compose(self) -> ComposeResult:
        with Vertical(classes="workspace"):
            yield Static(text(self.key), classes="case-key")
            yield RichLog(id="case-log", wrap=True, markup=False, auto_scroll=False)
            yield Static("Loading verified log…", id="problem")
            with Horizontal(classes="buttons"):
                yield Button("Esc Back", id="cancel", compact=True)
                yield Button("F5 Refresh", id="refresh-log", compact=True)

    def on_mount(self):
        self.action_reload()

    @on(Button.Pressed, "#refresh-log")
    @work(exclusive=True)
    async def action_reload(self):
        output = self.query_one("#case-log", RichLog)
        self.problem("Loading verified log…")
        try:
            data = await asyncio.to_thread(self.app.center.case_log, self.job, self.key)
        except ERRORS as error:
            output.clear()
            self.problem(error)
            return
        output.clear()
        output.write(text(data.removeprefix(self.key + "\n")))
        output.focus()
        self.problem("")


class Inspector(Popup):
    BINDINGS: ClassVar = [
        ("l", "page('live')", "Log"),
        ("c", "page('cases')", "Cases"),
        ("d", "page('details')", "Details"),
        ("p", "control('pause')", "Pause or resume"),
        ("a", "control('abort')", "Abort"),
        ("r", "control('retry')", "Retry"),
        ("g", "control('collect')", "Collect"),
    ]

    def __init__(self, identifier):
        super().__init__()
        self.identifier = identifier
        self.job = None
        self.view = None
        self.visible_page = None
        self.pending = False
        self.reading = False

    def compose(self) -> ComposeResult:
        with Vertical(classes="workspace", id="inspector"):
            yield Static("Loading job…", id="job-summary")
            yield Static("", id="job-detail")
            with Horizontal(classes="buttons", id="job-tabs"):
                yield Button("L Live log", id="live-tab", compact=True)
                yield Button("C Cases", id="cases-tab", compact=True)
                yield Button("D Details", id="details-tab", compact=True)
            yield RichLog(id="live", wrap=True, markup=False)
            yield Table("cases")
            with VerticalScroll(id="details"):
                yield Static("", id="info")
            yield Static("", id="case-summary")
            yield Static("", id="problem")
            with Horizontal(classes="buttons"):
                yield Button("Esc Back", id="cancel", compact=True)
                for key, label in ACTIONS.items():
                    yield Button(
                        label,
                        id=key,
                        classes="control",
                        compact=True,
                        variant="error" if key == "abort" else "primary",
                        disabled=True,
                    )

    async def on_mount(self):
        for widget in self.query(".control"):
            widget.display = False
        self.action_page("live", explicit=False)
        await self.sync()
        self.set_interval(2.5, self.tick)

    def tick(self):
        if self.app.screen is self and not self.pending and not self.reading:
            self.load_job()

    @work(group="job-read")
    async def load_job(self):
        await self.sync()

    async def sync(self):
        if self.reading:
            return
        self.reading = True
        identifier = self.identifier
        try:
            job = await asyncio.to_thread(self.app.center.detail, identifier)
        except ERRORS as error:
            self.problem(error)
            return
        finally:
            self.reading = False
        if identifier != self.identifier:
            return
        if job != self.job:
            self.job = job
            self.render_job()
        self.enable_actions()

    def enable_actions(self):
        if not self.job:
            return
        for button in self.query(".control"):
            button.display = button.id in self.job["actions"]
            button.disabled = self.pending

    def render_job(self):
        job = self.job
        line = text(job["host"] + "  /  " + job["label"] + "     ")
        line.append_text(status_text(job, THEMES[self.app.palette]))
        line.append(f"    {job['completed']} / {job['planned']}")
        self.query_one("#job-summary", Static).update(line)
        detail = job.get("current") or job["message"] or job.get("last_key") or job["id"]
        if job.get("recovery_required"):
            detail = "Resolve native cleanup before retrying. " + detail
        self.query_one("#job-detail", Static).update(text(detail))
        output = self.query_one("#live", RichLog)
        output.clear()
        output.write(text("\n".join(job["log"]) or "No coordinator output for this host yet."))
        cases = self.query_one("#cases", Table)
        cases.populate(
            ("ID", "Status", "Test case", "Log"),
            [
                (
                    case["key"],
                    (
                        text(case["id"]),
                        text(case["status"]),
                        text(case["title"]),
                        "Enter" if case["log"] and job.get("report") else "—",
                    ),
                )
                for case in job["cases"]
            ],
        )
        fields = (
            "id",
            "ssh",
            "platform",
            "campaign",
            "build",
            "build_file",
            "package_bytes",
            "created",
            "deadline",
            "started",
            "ended",
            "updated",
            "selected",
            "last_key",
            "last_status",
            "cleanup",
            "retry_of",
            "suite_commit",
            "package",
            "report",
        )
        self.query_one("#info", Static).update(
            text(
                "\n".join(
                    key.replace("_", " ").capitalize() + "   " + str(job[key])
                    for key in fields
                    if job.get(key) is not None
                )
            )
        )
        self.action_page(self.view or ("cases" if job["cases"] else "live"), explicit=False)

    @on(Button.Pressed, "#job-tabs Button")
    def page_button(self, event):
        self.action_page(event.button.id.removesuffix("-tab"))

    def action_page(self, page, explicit=True):
        if explicit:
            self.view = page
        for key in ("live", "cases", "details"):
            self.query_one("#" + key).display = key == page
            self.query_one("#" + key + "-tab", Button).variant = "primary" if key == page else "default"
        self.query_one("#case-summary").display = page == "cases"
        if page == "cases":
            self.describe()
        if (
            explicit
            or self.visible_page is None
            or self.focused is None
            or self.focused.id == self.visible_page
        ):
            self.query_one("#" + page).focus()
        self.visible_page = page

    def selected(self):
        if not self.job:
            return None
        key = self.query_one("#cases", Table).current()
        return next((row for row in self.job["cases"] if row["key"] == key), None)

    @on(Table.RowHighlighted, "#cases")
    def describe(self):
        row = self.selected()
        detail = "Case results appear after publication."
        if row:
            issue = row.get("diagnosis") or row.get("detail") or row.get("first_step") or row.get("reason")
            detail = row["key"] + ("\n" + issue if issue else "")
        self.query_one("#case-summary", Static).update(text(detail))

    @on(Table.RowSelected, "#cases")
    def case_log(self):
        row = self.selected()
        if row and row["log"] and self.job.get("report"):
            self.app.push_screen(CaseLog(self.identifier, row["key"]))
        else:
            self.problem("This case has no retained log.")

    @on(Button.Pressed, ".control")
    def control_button(self, event):
        self.action_control(event.button.id)

    def action_control(self, action):
        if not self.job or self.pending:
            return
        available = self.job["actions"]
        if action == "pause" and "resume" in available:
            action = "resume"
        if action not in available:
            self.problem("This action is unavailable for the current job.")
            return
        if action in {"abort", "retry", "collect"}:
            self.app.push_screen(Confirm(action, self.job), self.send_control)
        else:
            self.send_control(action)

    @work(group="job-action")
    async def send_control(self, action):
        if not action or self.pending:
            return
        self.pending = True
        self.enable_actions()
        self.problem("Sending request…")
        try:
            jobs = await asyncio.to_thread(self.app.center.control, self.identifier, action)
            if action == "retry":
                self.identifier = jobs[0]["id"]
                self.job = None
                self.view = None
            self.problem("")
            await self.sync()
        except ERRORS as error:
            self.problem(error)
        finally:
            self.pending = False
            self.enable_actions()
