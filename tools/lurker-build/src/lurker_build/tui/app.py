"""Keyboard-driven Build dashboard. Slow preparation runs outside Textual's event loop."""

import asyncio
from typing import ClassVar

from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Footer, Input, Select, Static

from ..common.console import clean
from . import tables, themes
from .dialogs import ERRORS, Confirm, HostEditor
from .inspector import Inspector


class Workbench(Horizontal):
    def on_resize(self):
        self.app.dimensions_changed()


class BuildApp(App):
    TITLE = "Lurker Build"
    ENABLE_COMMAND_PALETTE = False
    CSS_PATH = "dashboard.tcss"
    BINDINGS: ClassVar = [
        ("h", "hosts", "Hosts"),
        ("j", "jobs", "Jobs"),
        ("space", "mark", "Select"),
        ("b", "launch", "Run"),
        ("a", "add", "Add"),
        ("e", "edit", "Edit"),
        ("t", "palette", "Theme"),
        ("q", "quit", "Quit"),
        Binding("delete", "remove", "Remove", show=False),
        Binding("ctrl+r", "reload", "Refresh", show=False),
        Binding("shift+b,B", "single", "Run host", show=False),
    ]

    def __init__(self, center):
        super().__init__()
        themes.register(self)
        self.center = center
        self.preference = center.config.parent / ".lurker-build-theme"
        self.theme = themes.saved(self.preference)
        self.data = None
        self.checked = set()
        self.offline = False
        self.launching = False
        self.filter_name = "all"
        self.previous_size = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="brand-bar"):
            yield Static("◆  Lurker Build", id="wordmark")
            yield Static("Connecting…", id="counts", markup=False)
            yield Select(
                [(p["name"], key) for key, p in themes.PALETTES.items()],
                value=self.theme,
                allow_blank=False,
                id="palette",
                compact=True,
            )
        with Horizontal(id="launcher"):
            yield Static("Revision", classes="field")
            yield Input(value="HEAD", id="revision", compact=True)
            yield Select(
                [("Packages", "build"), ("Validation", "validate")],
                value="build",
                allow_blank=False,
                id="kind",
                compact=True,
            )
            yield Button("Build all", id="run", variant="primary", disabled=True, compact=True)
        yield Static("", id="alert", markup=False)
        with Workbench(id="workbench"):
            with Vertical(id="inventory"):
                yield Static("Build targets", id="host-title", classes="heading", markup=False)
                yield DataTable(
                    id="host-table",
                    show_header=False,
                    cursor_type="row",
                    cursor_foreground_priority="renderable",
                )
                yield Static("Add an SSH host to get started.", id="host-empty")
                with Horizontal(id="host-run"):
                    yield Button("Mark all", id="select-all", compact=True)
                    yield Button("Run host", id="single", compact=True)
                with Horizontal(id="actions"):
                    yield Button("Add", id="add", compact=True)
                    yield Button("Edit", id="edit", compact=True)
                    yield Button("Remove", id="remove", compact=True)
            with Vertical(id="history"):
                with Horizontal(id="filters"):
                    yield Button("All jobs", id="all", compact=True, classes="chosen")
                    yield Button("Active", id="active", compact=True)
                    yield Button("Issues", id="issues", compact=True)
                    yield Static("", id="filter-gap")
                    yield Button("Inspect", id="inspect", compact=True)
                yield DataTable(id="job-table", cursor_type="row", cursor_foreground_priority="renderable")
                yield Static("", id="job-empty", markup=False)
        yield Static("", id="detail", markup=False)
        yield Footer(compact=True)

    async def on_mount(self):
        self.home = self.screen
        await self.action_reload()
        self.action_hosts()
        self.set_interval(2, self.action_reload)

    def alert(self, problem):
        note = self.home.query_one("#alert", Static)
        note.update(clean(problem))
        note.display = bool(problem)

    async def action_reload(self):
        if self.screen is not self.home:
            return
        try:
            data = await asyncio.to_thread(self.center.snapshot)
        except ERRORS as error:
            self.offline = True
            self.alert(error)
            self.home.query_one("#counts", Static).update("Disconnected")
            for action in ("run", "single", "add", "edit", "remove"):
                self.home.query_one("#" + action, Button).disabled = True
            return
        if self.offline or self.data != data:
            self.offline = False
            self.data = data
            self.alert("\n".join(data["warnings"]))
            self.rebuild()

    def dimensions_changed(self):
        if self.data and self.previous_size != self.size:
            self.call_after_refresh(self.rebuild)

    def rebuild(self):
        if not self.data:
            return
        self.previous_size = self.size
        data = self.data
        active = sum(j["active"] for j in data["jobs"])
        issues = sum(not j["active"] and j["status"] != "PASS" for j in data["jobs"])
        self.home.query_one("#counts", Static).update(
            "Disconnected" if self.offline else f"Live   {active} active   {issues} issues"
        )
        wide = self.size.width >= 115 and self.size.height >= 34
        self.home.query_one("#inventory").set_class(wide, "wide")
        hosts = self.home.query_one("#host-table", DataTable)
        tables.targets(hosts, data, self.checked, self.theme, wide)
        hosts.display = bool(hosts.row_count)
        self.home.query_one("#host-empty").display = not hosts.row_count
        jobs = self.home.query_one("#job-table", DataTable)
        tables.jobs(jobs, data, self.filter_name, self.theme, self.size.width)
        jobs.display = bool(jobs.row_count)
        placeholder = self.home.query_one("#job-empty", Static)
        placeholder.display = not jobs.row_count
        placeholder.update(
            "No matching jobs" if data["jobs"] else "No jobs yet\n\nRun a build to see progress and logs."
        )
        for name, count in (("all", len(data["jobs"])), ("active", active), ("issues", issues)):
            button = self.home.query_one("#" + name, Button)
            button.label = f"{name.title()} {count}"
            button.set_class(name == self.filter_name, "chosen")
        self.home.query_one("#add", Button).disabled = self.offline or len(data["hosts"]) == len(
            data["targets"]
        )
        self.home.query_one("#inspect", Button).disabled = not jobs.row_count
        self.update_selection()

    def current(self, kind):
        if self.data:
            key = tables.row_id(self.home.query_one("#" + kind + "-table", DataTable))
            return next((item for item in self.data[kind + "s"] if item["id"] == key), None)
        return None

    def available(self):
        return [host["id"] for host in self.data["hosts"] if not host["busy"]] if self.data else []

    def update_selection(self):
        if not self.data:
            return
        active = self.available()
        total = len(self.data["hosts"])
        mode = self.home.query_one("#kind", Select).value
        verb = "Build" if mode == "build" else "Validate"
        count = len(self.checked or active)
        scope = "selected" if self.checked else "all" if len(active) == total else "ready"
        run = self.home.query_one("#run", Button)
        run.label = "Preparing…" if self.launching else f"{verb} {scope} ({count})"
        invalid = not self.checked.issubset(active)
        run.disabled = self.offline or self.launching or not count or invalid
        toggle = self.home.query_one("#select-all", Button)
        toggle.label = "Clear" if self.checked else "Mark all"
        toggle.disabled = not (active or self.checked)
        self.home.query_one("#host-title", Static).update(
            f"{len(self.checked)} of {total} selected" if self.checked else f"Targets  {total}"
        )
        host = self.current("host")
        live = host and any(j["active"] and j["host"] == host["id"] for j in self.data["jobs"])
        for name in ("edit", "remove"):
            self.home.query_one("#" + name, Button).disabled = self.offline or not host or bool(live)
        self.home.query_one("#single", Button).disabled = (
            not host or host["busy"] or self.offline or self.launching
        )
        job = self.current("job")
        if invalid:
            detail = "A selected host became unavailable. Clear the selection to continue."
        elif job and self.focused is self.home.query_one("#job-table"):
            detail = f"{job['kind'].title()} · {job['commit'][:8]} · {job['problem'] or job['detail']}"
        elif host:
            detail = f"{host['ssh']}  ·  {host['output_root']}  ·  {host['build_jobs']} compiler jobs"
            if host["busy"]:
                detail += "  ·  Outstanding job"
        else:
            detail = "Press A to configure a native builder."
        self.home.query_one("#detail", Static).update(detail)

    def on_data_table_row_highlighted(self):
        self.update_selection()

    def on_data_table_row_selected(self, event: DataTable.RowSelected):
        if event.data_table.id == "host-table":
            self.action_mark()
        else:
            self.action_inspect()

    def on_select_changed(self, event: Select.Changed):
        if event.select.id == "palette" and event.value in themes.PALETTES and event.value != self.theme:
            self.theme = event.value
            try:
                themes.save(self.preference, self.theme)
            except ERRORS as error:
                self.alert(error)
            self.rebuild()
        if event.select.id == "kind":
            self.update_selection()

    def on_button_pressed(self, event: Button.Pressed):
        name = event.button.id
        if name in ("all", "active", "issues"):
            self.filter_name = name
            self.rebuild()
            self.action_jobs()
        elif name == "select-all":
            self.checked = set() if self.checked else set(self.available())
            self.rebuild()
        elif name in ("add", "edit", "remove", "single", "inspect"):
            getattr(self, "action_" + name)()
        elif name == "run":
            self.action_launch()

    def on_input_submitted(self, event: Input.Submitted):
        if event.input.id == "revision":
            self.action_hosts()

    def action_palette(self):
        picker = self.home.query_one("#palette", Select)
        picker.focus()
        picker.action_show_overlay()

    def action_hosts(self):
        target = self.home.query_one("#host-table", DataTable)
        (target if target.row_count else self.home.query_one("#add")).focus()
        self.update_selection()

    def action_jobs(self):
        table = self.home.query_one("#job-table", DataTable)
        if table.row_count:
            table.focus()
            self.update_selection()

    def action_mark(self):
        if self.focused is not self.home.query_one("#host-table"):
            return
        host = self.current("host")
        if not host:
            return
        if host["id"] in self.checked:
            self.checked.remove(host["id"])
        elif not host["busy"]:
            self.checked.add(host["id"])
        self.rebuild()

    def action_inspect(self):
        if job := self.current("job"):
            self.push_screen(Inspector(self.center, job), self.closed)

    async def closed(self, _):
        await self.action_reload()

    def action_add(self):
        if self.data and not self.home.query_one("#add", Button).disabled:
            self.push_screen(HostEditor(self.center, self.data), self.host_edited)

    def action_edit(self):
        if (host := self.current("host")) and not self.home.query_one("#edit", Button).disabled:
            self.push_screen(HostEditor(self.center, self.data, host), self.host_edited)

    async def host_edited(self, saved):
        if saved:
            await self.action_reload()
            self.action_hosts()

    def action_remove(self):
        host = self.current("host")
        if not host or self.home.query_one("#remove", Button).disabled:
            return
        version = self.data["config_version"]

        async def remove(confirmed):
            if not confirmed:
                return
            try:
                await asyncio.to_thread(self.center.edit, "remove", host["id"], {}, expected=version)
                self.checked.discard(host["id"])
                await self.host_edited(True)
            except ERRORS as error:
                self.alert(error)

        self.push_screen(
            Confirm(
                "Remove SSH host?", f"Remove {host['ssh']}? Retained job history stays available.", "Remove"
            ),
            remove,
        )

    def action_single(self):
        if (host := self.current("host")) and not self.home.query_one("#single", Button).disabled:
            self.prepare([host["id"]])

    def action_launch(self):
        if not self.home.query_one("#run", Button).disabled:
            self.prepare([name for name in self.available() if not self.checked or name in self.checked])

    @work
    async def prepare(self, ids):
        if self.launching:
            return
        if self.focused and self.focused.id in ("run", "single"):
            self.action_hosts()
        self.launching = True
        self.update_selection()
        self.alert("")
        try:
            operation = await asyncio.to_thread(
                self.center.start,
                ids,
                self.home.query_one("#revision", Input).value.strip(),
                self.home.query_one("#kind", Select).value,
                expected=self.data["config_version"],
            )
        except ERRORS as error:
            self.alert(error)
        else:
            self.checked.difference_update(ids)
            self.filter_name = "all"
            self.notify(operation, title="Started")
            await self.action_reload()
        finally:
            self.launching = False
            self.rebuild()
