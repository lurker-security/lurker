"""Persistent terminal command center. Job lifetimes are independent of this app."""

import asyncio
from functools import partial

from textual import on
from textual.app import App
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, SelectionList, Static

from ..checks import describe_issues
from ..jobs import KINDS, RETRYABLE, Center
from ..workspace import TERMINAL
from .appearance import PALETTES, preferred, save_theme, themes
from .dialogs import Confirm, HostEditor, Info, RunDialog, ThemePicker, button
from .panels import HostPicker, JobGrid, Transcript, job_details

HELP = """1 / 2 / 3   Focus hosts, jobs or log
↑ ↓         Move the host or job cursor
Space       Select or deselect the highlighted host
A           Select all available hosts or clear
N E Del     Add, edit or remove the highlighted host
R           Choose and run a job on checked hosts
F           Filter jobs by status
I           View job details and full diagnosis
P           Pause or resume the highlighted job
B Y         Abort or retry / reconnect a job
[ ]         View earlier or later log output
U L         Follow latest output or expand the log
T           Choose a theme
Esc         Close a dialog or restore the log
Q           Quit and leave jobs running

Pause and abort take effect at safe checkpoints.
Changes already made on a host are preserved."""

SHORTCUTS = {
    "1": "hosts",
    "2": "jobs",
    "3": "log",
    "n": "add",
    "e": "edit",
    "delete": "remove",
    "f": "filter",
    "i": "details",
    "p": "pause",
    "b": "abort",
    "y": "retry",
    "left_square_bracket": "earlier",
    "right_square_bracket": "later",
    "u": "latest",
    "escape": "restore",
    "ctrl+r": "reload",
}


class CommandCenter(App):
    TITLE = "Lurker Env"
    ENABLE_COMMAND_PALETTE = False
    CSS_PATH = "dashboard.tcss"
    BINDINGS = [
        Binding("a", "all", "All"),
        Binding("r", "run_selected", "Run"),
        Binding("l", "expand", "Log"),
        Binding("t", "appearance", "Theme"),
        Binding("question_mark", "help", "Help", key_display="?"),
        Binding("q", "quit", "Quit"),
        *(Binding(key, action, show=False) for key, action in SHORTCUTS.items()),
    ]

    def __init__(self, center):
        super().__init__()
        self.center = center
        for theme in themes():
            self.register_theme(theme)
        self.palette_name = preferred(center.path)
        self.theme = "lurker-" + self.palette_name
        self.data = None
        self.hosts = HostPicker()
        self.jobs = JobGrid()
        self.transcript = Transcript(center)
        self.sync_lock = asyncio.Lock()
        self.expanded = False

    def compose(self):
        with Horizontal(id="header"):
            yield Static("Lurker Env", id="brand")
            yield Static("Command center", id="title")
            yield Static("Connecting…", id="connection", markup=False)
            yield button(PALETTES[self.palette_name]["name"], "appearance")
            yield button("?", "help")
        with Horizontal(id="workspace"):
            with Vertical(id="inventory", classes="panel"):
                yield self.hosts
                yield Static(id="host-description", markup=False)
                with Horizontal(classes="toolbar"):
                    yield button("Add", "add")
                    yield button("Edit", "edit")
                    yield button("Remove", "remove")
            with Vertical(id="history", classes="panel"):
                yield self.jobs
                with Horizontal(classes="toolbar"):
                    yield button("Run job", "run_selected", variant="primary")
                    yield button("Filter", "filter")
                    yield button("Details", "details")
        with Vertical(id="inspector", classes="panel"):
            yield self.transcript
            with Horizontal(classes="toolbar"):
                yield button("Pause", "pause")
                yield button("Abort", "abort", variant="error")
                yield button("Retry", "retry", variant="primary")
                yield button("Earlier", "earlier")
                yield button("Later", "later")
                yield button("Latest", "latest")
                yield button("Expand", "expand")
        yield Footer(show_command_palette=False)

    async def on_mount(self):
        self.hosts.focus()
        await self.refresh_site()
        self.set_interval(1.2, self.poll_center)

    async def poll_center(self):
        if not isinstance(self.screen, ModalScreen) and not self.sync_lock.locked():
            await self.refresh_site()

    async def refresh_site(self, *, host=None, job=None):
        async with self.sync_lock:
            try:
                state = await asyncio.to_thread(self.center.snapshot)
            except (OSError, ValueError, RuntimeError) as error:
                self.notify(str(error), severity="error", title="Could not refresh")
                self.query_one("#connection", Static).update("Disconnected")
                return
            self.data = state
            if not isinstance(self.screen, ModalScreen):
                self.render_site(host, job)

    def render_site(self, host=None, job=None):
        if not self.data or isinstance(self.screen, ModalScreen):
            return
        self.hosts.reload(self.data, host)
        self.jobs.reload(self.data, PALETTES[self.palette_name], job)
        active = sum(j["status"] not in TERMINAL for j in self.data["jobs"])
        self.query_one("#connection", Static).update(f"● Live   {active} active")
        self.query_one("#history").border_title = f"{self.jobs.filter_name} · {self.jobs.row_count}"
        self.render_hosts()
        self.render_job()

    def on_resize(self):
        if self.data:
            self.call_after_refresh(self.render_site)

    @on(SelectionList.SelectionHighlighted)
    @on(SelectionList.SelectedChanged)
    def render_hosts(self):
        count = len(self.hosts.selected)
        self.query_one("#inventory").border_title = f"SSH hosts · {count}/{len(self.hosts.inventory)}"
        self.query_one("#host-description", Static).update(self.hosts.caption)
        for key in ("edit", "remove"):
            self.query_one("#" + key, Button).disabled = not self.hosts.current_host
        run = self.query_one("#run_selected", Button)
        run.label = f"Run job ({count})" if count else "Run job"
        run.disabled = not count

    @on(DataTable.RowHighlighted)
    def render_job(self):
        job = self.jobs.current_job
        status = job["status"] if job else None
        if job:
            label = f"{job['host']} / {KINDS[job['kind']]} · {status.title()}"
            if job["lock_retained"]:
                label += " · Check lock"
        else:
            label = "Job log"
        self.query_one("#retry", Button).label = "Reconnect" if job and job.get("can_reconnect") else "Retry"
        self.query_one("#inspector").border_title = label
        self.query_one("#pause", Button).label = "Resume" if status in {"paused", "pausing"} else "Pause"
        for key, enabled in {
            "pause": status in {"queued", "running", "resuming", "paused", "pausing"},
            "abort": bool(job) and status not in TERMINAL and status != "aborting",
            "retry": status in RETRYABLE,
            "details": bool(job),
        }.items():
            self.query_one("#" + key, Button).disabled = not enabled
        if not self.hosts.inventory and not self.jobs.row_count:
            empty = "Press N to add your first SSH host."
        elif self.jobs.filter_name != "All jobs":
            empty = "No matching jobs. Press F to change filter."
        else:
            empty = "Select hosts with Space or A, then press R to run a job."
        self.transcript.show_job(job, empty=empty)

    async def on_button_pressed(self, event):
        key = event.button.id
        if key in {*SHORTCUTS.values(), "appearance", "help", "run_selected", "expand"}:
            await self.run_action(key)

    def action_hosts(self):
        self.action_restore()
        self.hosts.focus()

    def action_jobs(self):
        self.action_restore()
        self.jobs.focus()

    def action_log(self):
        self.transcript.focus()

    def action_help(self):
        self.push_screen(Info("Keyboard shortcuts", HELP))

    def action_appearance(self):
        def choose(name):
            if name:
                self.palette_name = name
                self.theme = "lurker-" + name
                self.query_one("#appearance", Button).label = PALETTES[name]["name"]
                self.render_site()
                try:
                    save_theme(self.center.path, name)
                except OSError as error:
                    self.notify(str(error), title="Theme changed for this session only", severity="warning")

        self.push_screen(ThemePicker(self.palette_name), choose)

    async def action_reload(self):
        await self.refresh_site()

    def action_all(self):
        self.action_restore()
        self.hosts.toggle_available()
        self.hosts.focus()

    async def host_saved(self, name):
        if name:
            self.action_hosts()
            await self.refresh_site(host=name)

    def action_add(self):
        if self.data:
            self.push_screen(HostEditor(self.center, self.data), self.host_saved)

    def action_edit(self):
        if self.hosts.current_host:
            self.push_screen(HostEditor(self.center, self.data, self.hosts.current_host), self.host_saved)

    def action_remove(self):
        name = self.hosts.current_name
        if not name:
            return
        remove = partial(self.center.update_host, "remove", name, expected=self.data["revision"])
        self.push_screen(
            Confirm(
                "Remove SSH host?",
                f"Remove {name} from the inventory? Past jobs and logs will stay available. The remote machine will be unchanged.",
                "Remove",
                remove,
                danger=True,
            ),
            self.host_removed,
        )

    async def host_removed(self, result):
        if result is not None:
            self.action_hosts()
            await self.refresh_site()

    def action_run_selected(self):
        if not self.hosts.selected:
            self.notify("Select hosts with Space or A before running a job.", severity="warning")
            return
        self.push_screen(RunDialog(self.center, self.data, self.hosts.selected), self.submitted)

    async def submitted(self, result):
        if result:
            self.hosts.deselect_all()
            self.action_jobs()
            await self.refresh_site(job=result)

    def action_filter(self):
        self.action_jobs()
        self.jobs.next_filter()
        self.render_site()

    async def action_details(self):
        job = self.jobs.current_job
        if not job:
            return
        body = job_details(job)
        if job["status"] in RETRYABLE:
            try:
                issues = await asyncio.to_thread(self.center.issues, job["id"])
            except (OSError, ValueError, KeyError) as error:
                body += f"\n\nCould not read the checklist. {error}"
            else:
                if issues:
                    body += f"\n\nChecks needing attention ({len(issues)})\n" + describe_issues(issues)
        self.push_screen(Info("Job details", body))

    async def action_pause(self):
        job = self.jobs.current_job
        if not job or job["status"] in TERMINAL or job["status"] == "aborting":
            return
        action = "resume" if job["status"] in {"pausing", "paused"} else "pause"
        try:
            await asyncio.to_thread(self.center.control, job["id"], action)
        except (OSError, ValueError, RuntimeError) as error:
            self.notify(str(error), severity="error")
        await self.refresh_site()

    def action_abort(self):
        job = self.jobs.current_job
        if job and job["status"] not in TERMINAL and job["status"] != "aborting":
            self.confirm_job(job, "abort", "Stop at the next safe checkpoint. Completed changes will remain.")

    def action_retry(self):
        job = self.jobs.current_job
        if job and job["status"] in RETRYABLE:
            if job.get("can_reconnect"):
                self.confirm_job(job, "reconnect", "Check the original worker and restore its controls.")
                return
            message = "Start a new attempt with the original settings. Keep the previous log."
            if job["upgrade"]:
                message += "\nThis includes a system package upgrade."
            if job["lock_retained"]:
                message += "\nA host lock may remain. Check the operation before retrying."
            self.confirm_job(job, "retry", message)

    def confirm_job(self, job, action, message):
        async def complete(updated):
            if updated:
                self.action_jobs()
                await self.refresh_site(job=updated["id"])

        title = f"{action.title()} {KINDS[job['kind']]} on {job['host']}?"
        self.push_screen(
            Confirm(
                title,
                message,
                action.title(),
                partial(self.center.control, job["id"], action),
                danger=action == "abort",
            ),
            complete,
        )

    def action_expand(self):
        self.expanded = not self.expanded
        self.query_one("#workspace").display = not self.expanded
        self.query_one("#expand", Button).label = "Restore" if self.expanded else "Expand"
        if self.expanded:
            self.transcript.focus()
        else:
            self.jobs.focus()

    def action_restore(self):
        if self.expanded:
            self.action_expand()

    def action_earlier(self):
        self.transcript.navigate(self.jobs.current_job, "earlier")

    def action_later(self):
        self.transcript.navigate(self.jobs.current_job, "later")

    def action_latest(self):
        self.transcript.navigate(self.jobs.current_job, "latest")


def launch(args):
    center = Center(args.config, repo=args.repo, commit=args.commit)
    center.site()
    CommandCenter(center).run()
    return 0
