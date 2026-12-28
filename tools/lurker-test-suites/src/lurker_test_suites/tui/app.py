"""Keyboard and mouse access to the same durable jobs as the other clients."""

import asyncio
from typing import ClassVar

from lurker_lab.common.records import atomic_json
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import Footer, Input, Select, Static

from ..history import FINISHED, optional, registry
from .dialogs import Inventory, Setup
from .inspector import Inspector
from .launch import LaunchPanel
from .matrix import Matrix
from .widgets import (
    ERRORS,
    THEMES,
    Table,
    build_label,
    status_text,
    text,
    theme,
    time_label,
)


class Console(App):
    TITLE = "Lurker Test Suites"
    CSS_PATH = "console.tcss"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS: ClassVar = [
        ("ctrl+r", "run_jobs", "Run"),
        ("f2", "matrix", "Case matrix"),
        ("f3", "inventory", "SSH hosts"),
        ("f4", "appearance", "Theme"),
        ("f5", "reload", "Refresh"),
        Binding("f6", "files", "Build files", show=False),
        Binding("slash", "filter", "Find", key_display="/"),
        Binding("escape", "clear_filter", "Clear filter", show=False),
        ("q", "quit", "Quit"),
    ]

    def __init__(self, center, initial_theme=None):
        super().__init__()
        self.center = center
        self.preferences = None if center.needs_setup() else registry(center.site()) / "terminal.json"
        preferences = optional(self.preferences) if self.preferences else None
        self.palette = initial_theme or (preferences or {}).get("theme")
        if self.palette not in THEMES:
            self.palette = "material-dark"
        for key in THEMES:
            self.register_theme(theme(key))
        self.theme = "lts-" + self.palette
        self.data = None
        self.offline = True
        self.loading = False

    def compose(self) -> ComposeResult:
        with Horizontal(id="brand"):
            yield Static("Lurker  /  Test Suites", id="title")
            yield Static("Connecting…", id="connection")
            yield Select(
                [(value["name"], key) for key, value in THEMES.items()],
                value=self.palette,
                allow_blank=False,
                compact=True,
                id="theme",
            )
        yield LaunchPanel()
        yield Static("Job overview", id="summary")
        yield Input(placeholder="/  Find by host, campaign, status or build", id="job-search", compact=True)
        yield Table("jobs")
        yield Static("", id="message")
        yield Footer()

    async def on_mount(self):
        self.home_screen = self.screen
        if self.preferences is None:
            self.push_screen(Setup(), self.configured)
            return
        await self.start_dashboard()

    async def configured(self, ready):
        if not ready:
            self.exit()
            return
        self.preferences = registry(self.center.site()) / "terminal.json"
        await self.start_dashboard()
        if self.data and not self.data["hosts"]:
            self.action_inventory()

    async def start_dashboard(self):
        await self.sync()
        self.set_interval(2.5, self.poll)
        self.query_one("#jobs").focus()

    def poll(self):
        if self.screen is self.home_screen and not self.loading:
            self.action_reload()

    @work(group="refresh")
    async def action_reload(self):
        await self.sync()

    async def sync(self):
        if self.loading:
            return
        self.loading = True
        try:
            data = await asyncio.to_thread(self.center.overview)
            if self.screen is not self.home_screen:
                return
            reconnect = self.offline
            self.offline = False
            self.query_one("#connection", Static).update(f"● Live   {len(data['hosts'])} hosts")
            if data != self.data or reconnect:
                self.data = data
                self.render_data()
        except ERRORS as error:
            self.offline = True
            self.query_one("#connection", Static).update("Disconnected")
            self.query_one("#message", Static).update(text(error))
        finally:
            self.loading = False

    def action_run_jobs(self):
        self.query_one(LaunchPanel).launch()

    def action_files(self):
        self.query_one(LaunchPanel).pick_files()

    def render_data(self):
        self.query_one(LaunchPanel).load(self.data)
        self.render_jobs()

    def action_filter(self):
        self.query_one("#job-search").focus()

    def action_clear_filter(self):
        self.query_one("#job-search", Input).value = ""
        self.focus_jobs()

    @on(Input.Submitted, "#job-search")
    def focus_jobs(self):
        self.query_one("#jobs").focus()

    @on(Input.Changed, "#job-search")
    def render_jobs(self):
        if self.data is None:
            return
        query = self.query_one("#job-search", Input).value.strip().casefold()
        fields = (
            "id",
            "ssh",
            "platform",
            "status",
            "host_status",
            "campaign",
            "label",
            "build",
            "build_file",
        )
        jobs = [
            job
            for job in self.data["jobs"]
            if not query or any(query in job.get(field, "").casefold() for field in fields)
        ]
        active = sum(j["status"] not in FINISHED and j["status"] != "interrupted" for j in jobs)
        passed = sum(j["status"] == "passed" for j in jobs)
        count = f"{len(jobs)} of {len(self.data['jobs'])}" if query else f"{len(jobs)} total"
        self.query_one("#summary", Static).update(
            f"Job overview    {count}    {active} active    {passed} passed    {len(jobs) - active - passed} need attention"
        )
        self.query_one("#jobs", Table).populate(
            ("Host", "Status", "Progress", "Campaign", "Submitted", "Build"),
            [
                (
                    job["id"],
                    (
                        text(job["host"]),
                        status_text(job, THEMES[self.palette]),
                        f"{job['completed']}/{job['planned']}",
                        text(job["label"]),
                        time_label(job["created"]),
                        text(job["build_file"]) if "build_file" in job else build_label(job["build"]),
                    ),
                )
                for job in jobs
            ],
        )
        message = (
            "Enter opens logs, results and controls. Times shown in the local timezone."
            if jobs
            else "No jobs yet. Press F3 to manage SSH hosts."
        )
        if self.data["hosts"] and not self.data["builds"] and not self.query_one(LaunchPanel).files:
            message = "Press F6 to choose build files or publish a build to " + self.data["package_root"]
        if query:
            message = ("Enter opens a job." if jobs else "No matching jobs.") + " Esc clears the filter."
        if not self.offline:
            self.query_one("#message", Static).update(text(message))

    @on(Table.RowSelected, "#jobs")
    def inspect_job(self, event):
        self.open_job(event.row_key.value, lambda _: self.action_reload())

    def open_job(self, identifier, callback):
        self.push_screen(Inspector(identifier), callback)

    def action_matrix(self):
        launcher = self.query_one(LaunchPanel)
        try:
            selection = launcher.selection(browse=True)
        except ValueError as error:
            self.notify(str(error), severity="warning")
            return
        label = self.data["campaigns"][selection["campaign"]]["label"]
        self.push_screen(Matrix(selection, label), launcher.completed)

    def action_inventory(self):
        self.push_screen(Inventory(), lambda _: self.action_reload())

    def action_appearance(self):
        picker = self.query_one("#theme", Select)
        picker.focus()
        picker.expanded = True

    @on(Select.Changed, "#theme")
    def change_theme(self, event):
        if event.value not in THEMES or event.value == self.palette:
            return
        self.palette = event.value
        self.theme = "lts-" + self.palette
        try:
            if self.preferences:
                atomic_json(self.preferences, {"theme": self.palette})
        except OSError as error:
            self.notify(str(error), severity="error")
        if self.data:
            self.render_data()
