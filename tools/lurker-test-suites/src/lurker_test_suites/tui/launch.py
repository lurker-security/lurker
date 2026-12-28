"""Campaign and build selection plus the exact dispatch review shared with the matrix."""

import asyncio

from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Select, SelectionList, Static

from .dialogs import Popup
from .files import BuildFiles
from .widgets import ERRORS, build_label, text


class HostPicker(Popup):
    def __init__(self, choices, names, reasons):
        super().__init__()
        self.choices = choices
        self.names = names
        self.reasons = reasons

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog picker"):
            yield Static("Select hosts", classes="heading")
            yield Static("Space toggles a host. Tab moves to the actions.")
            yield SelectionList(
                *[
                    (
                        text(f"{host['id']}   ·   {host['platform']}   ·   {host['ssh']}"),
                        host["id"],
                        host["id"] in self.names,
                    )
                    for host in self.choices
                ],
                id="list",
            )
            yield Static(text("   ".join(self.reasons)), id="problem")
            with Horizontal(classes="buttons"):
                yield Button("All", id="all", compact=True)
                yield Button("Clear", id="clear", compact=True)
                yield Button("Cancel", id="cancel", compact=True)
                yield Button("Apply", id="apply", variant="primary", compact=True)

    @on(Button.Pressed, "#all")
    def choose_all(self):
        self.query_one(SelectionList).select_all()

    @on(Button.Pressed, "#clear")
    def clear(self):
        self.query_one(SelectionList).deselect_all()

    @on(Button.Pressed, "#apply")
    def apply_selection(self):
        self.dismiss(set(self.query_one(SelectionList).selected))


def selected_packages(selection, files):
    """Limit local paths to the exact hosts included in a campaign or matrix."""
    selected = {name: files[name] for name in selection["hosts"] if name in files}
    if selected:
        selection["build_files"] = selected
        if len(selected) == len(selection["hosts"]):
            selection["build"] = None
    else:
        selection.pop("build_files", None)
    return selection


class Review(Popup):
    def __init__(self, selection, label):
        super().__init__()
        self.selection = selection
        self.campaign = label
        self.pending = False

    def compose(self) -> ComposeResult:
        matrix = self.selection["matrix"]
        files = self.selection.get("build_files", {})
        with Vertical(classes="dialog review"):
            yield Static(text("Run " + self.campaign + "?"), classes="heading")
            if self.selection["build"]:
                yield Static(text(self.selection["build"]))
            if files:
                yield Static("Use trusted files. This pilot saves a copy for retries.")
            with VerticalScroll(id="assignments"):
                for name in self.selection["hosts"]:
                    count = f"{len(matrix[name])} selected" if matrix else "Full campaign"
                    yield Static(text(f"{name}   ·   {count}"), classes="target")
                    if files:
                        yield Static(text(files.get(name, "Published build")))
                    if matrix:
                        yield Static(text("\n".join(matrix[name])), classes="keys")
            yield Static(
                "The worker installs the package, runs the tests and restores the previous installation."
            )
            yield Static("", id="problem")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel", compact=True)
                yield Button("Start run", id="start", variant="primary", compact=True)

    def action_cancel(self):
        if not self.pending:
            super().action_cancel()

    @on(Button.Pressed, "#start")
    @work
    async def submit(self):
        if self.pending:
            return
        self.pending = True
        self.query_one("#start", Button).disabled = True
        self.query_one("#cancel", Button).disabled = True
        self.problem("Preparing frozen assignments…")
        try:
            jobs = await asyncio.to_thread(self.app.center.submit, **self.selection)
        except ERRORS as error:
            self.problem(error)
            self.pending = False
            self.query_one("#start", Button).disabled = False
            self.query_one("#cancel", Button).disabled = False
            return
        self.dismiss(jobs)


class LaunchPanel(Horizontal):
    def __init__(self):
        super().__init__(id="launcher")
        self.data = None
        self.picked = None
        self.files = {}
        self.available = []
        self.names = []
        self.reasons = []

    def compose(self) -> ComposeResult:
        with Vertical(id="campaign-box"):
            yield Static("Campaign")
            yield Select(
                [("Default", "default")], value="default", allow_blank=False, id="campaign", compact=True
            )
        with Vertical(id="build-box"):
            yield Static("Published build", id="build-title")
            yield Select([], prompt="No builds", id="build", disabled=True, compact=True)
        with Vertical(id="files-box"):
            yield Static("F6")
            yield Button("Files", id="files", compact=True, disabled=True)
        with Vertical(id="hosts-box"):
            yield Static("Hosts")
            yield Button("Select", id="choose", compact=True)
        with Vertical(id="launch-box"):
            yield Static("Ctrl+R")
            yield Button("Run", id="run", variant="primary", compact=True, disabled=True)

    def load(self, data):
        previous = self.data
        self.data = data
        reset = not previous or previous["revision"] != data["revision"]
        if reset:
            self.picked = None
            self.files = {}
        if not previous or previous["campaigns"] != data["campaigns"]:
            menu = self.query_one("#campaign", Select)
            old = menu.value
            menu.set_options([(text(c["label"]), key) for key, c in data["campaigns"].items()])
            menu.value = old if old in data["campaigns"] else "default"
        if reset or previous["builds"] != data["builds"]:
            menu = self.query_one("#build", Select)
            old = menu.value
            builds = [item["id"] for item in data["builds"]]
            menu.set_options([(build_label(item), item) for item in builds])
            menu.disabled = not builds
            if builds and (not self.files or old in builds):
                menu.value = old if old in builds else builds[0]
        self.adjust()

    @on(Select.Changed, "#build")
    def adjust(self):
        if not self.data:
            return
        self.available = []
        self.reasons = []
        menu = self.query_one("#build", Select)
        menu.prompt = (
            "Files only" if self.files else ("Choose a build" if self.data["builds"] else "No builds")
        )
        self.query_one("#build-title", Static).update("Other hosts" if self.files else "Published build")
        build = menu.value
        current = next((b for b in self.data["builds"] if b["id"] == build), None)
        for host in self.data["hosts"]:
            if host["reserved_by"]:
                self.reasons.append(host["id"] + " reserved")
            elif host["id"] not in self.files and (
                host["target"] not in current["targets"] if current else self.files
            ):
                self.reasons.append(host["id"] + " missing package")
            else:
                self.available.append(host)
        self.names = [h["id"] for h in self.available if self.picked is None or h["id"] in self.picked]
        total = len(self.data["hosts"])
        button = self.query_one("#choose", Button)
        button.label = (
            f"All ({total})" if total and total == len(self.names) else f"{len(self.names)} of {total}"
        )
        button.disabled = not total
        files = self.query_one("#files", Button)
        files.disabled = not total
        files.label = f"Files {len(self.files)}" if self.files else "Files"
        self.query_one("#run", Button).disabled = not (
            self.names and (current or self.files) and not self.app.offline
        )

    @on(Button.Pressed, "#files")
    def pick_files(self):
        if self.data and self.data["hosts"]:
            value = self.query_one("#build", Select).value
            build = None if value == Select.NULL else value
            self.app.push_screen(BuildFiles(self.data, self.files, build), self.apply_files)

    def apply_files(self, result):
        if result is None:
            return
        files, build = result
        if self.picked is not None:
            self.picked.update(name for name, path in files.items() if self.files.get(name) != path)
        self.files = files
        self.query_one("#build", Select).value = build or Select.NULL
        self.adjust()
        self.app.render_jobs()

    @on(Button.Pressed, "#choose")
    def pick_hosts(self):
        if self.data:
            self.app.push_screen(HostPicker(self.available, self.names, self.reasons), self.apply_picks)

    def apply_picks(self, names):
        if names is not None:
            self.picked = names
            self.adjust()

    def selection(self, *, browse=False):
        if not self.data or self.app.offline or not self.names:
            raise ValueError("Choose at least one available host.")
        build = self.query_one("#build", Select).value
        campaign = self.query_one("#campaign", Select).value
        if build == Select.NULL and not self.files and not browse:
            raise ValueError("Press F6 to choose files or select a published build.")
        request = {
            "build": None if build == Select.NULL else build,
            "campaign": campaign,
            "hosts": self.names.copy(),
            "matrix": None,
            "expected": self.data["revision"],
        }
        return selected_packages(request, self.files)

    @on(Button.Pressed, "#run")
    def launch(self):
        try:
            selection = self.selection()
        except ValueError as error:
            self.app.notify(str(error), severity="warning")
            return
        label = self.data["campaigns"][selection["campaign"]]["label"]
        self.app.push_screen(Review(selection, label), self.completed)

    def completed(self, jobs):
        if jobs:
            self.app.notify(f"Submitted {len(jobs)} host job(s).")
        self.app.action_reload()
