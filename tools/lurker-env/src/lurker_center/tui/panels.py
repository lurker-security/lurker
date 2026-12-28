"""Refresh inventory, job rows and log pages without moving the operator's selection."""

import asyncio
from datetime import datetime

from rich.text import Text
from textual import work
from textual.widgets import DataTable, Log, SelectionList
from textual.widgets.selection_list import Selection

from ..jobs import KINDS, RETRYABLE
from ..workspace import TERMINAL
from .dialogs import PLATFORMS, address

FILTERS = {
    "All jobs": lambda s: True,
    "Active": lambda s: s not in TERMINAL,
    "Needs attention": lambda s: s in RETRYABLE,
    "Finished": lambda s: s in {"succeeded", "aborted"},
}


def job_details(job, diagnosis=""):
    def local(key):
        return (
            datetime.fromisoformat(job[key]).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
            if job[key]
            else "—"
        )

    lines = [
        f"{job['host']}   {KINDS[job['kind']]}   {job['status'].title()}",
        job["detail"],
        *(["", diagnosis] if diagnosis else []),
        "",
        f"SSH target   {job['ssh']}   ({PLATFORMS[job['platform']]})",
        f"Attempt      {job['attempt']}",
        f"Job ID       {job['id']}",
        f"Run ID       {job['run_id']}",
        f"Submitted    {local('created_at')}",
        f"Started      {local('started_at')}",
        f"Finished     {local('finished_at')}",
        f"Exit code    {job.get('code', '—')}",
    ]
    if job["retry_of"]:
        lines.append("Retry of     " + job["retry_of"])
    if job["commit"]:
        lines.append("Source       " + job["commit"])
    if job["kind"] != "doctor":
        lines.append("Upgrade      " + ("Yes" if job["upgrade"] else "No"))
    if job.get("can_reconnect"):
        lines.append("\nPress Y to reconnect to the original worker and restore its controls.")
    elif job["lock_retained"] and job["status"] in TERMINAL:
        lines.append("\nA host lock may remain. Check the operation before retrying.")
    if job["status"] in {"pausing", "resuming", "aborting"}:
        lines.append("\nWaiting for the current step to reach a safe checkpoint.")
    return "\n".join(lines)


class HostPicker(SelectionList):
    def __init__(self):
        super().__init__(id="hosts", compact=True)
        self.inventory = {}
        self.available = []
        self.revision = None

    def reload(self, state, focus=None):
        busy = {j["host"] for j in state["jobs"] if j["status"] not in TERMINAL}
        inventory = {host["id"]: host for host in state["hosts"]}
        available = [name for name in inventory if name not in busy]
        same = self.revision == state["revision"]
        if same and self.available == available and not focus:
            return
        keep = set(self.selected) if same else set()
        current = focus or self.current_name
        self.inventory = inventory
        self.revision = state["revision"]
        self.available = available
        self.clear_options()
        self.add_options(
            Selection(
                Text(name + (" · busy" if name in busy else ""), no_wrap=True, overflow="ellipsis"),
                name,
                name in keep and name not in busy,
                disabled=name in busy,
            )
            for name in inventory
        )
        if available:
            self.highlighted = list(inventory).index(current if current in available else available[0])

    @property
    def current_name(self):
        option = self.highlighted_option
        return option.value if option is not None else None

    @property
    def current_host(self):
        return self.inventory.get(self.current_name)

    @property
    def caption(self):
        if self.current_host:
            host = self.current_host
            return PLATFORMS[host["platform"]] + " · " + address(host)
        return "All hosts busy" if self.inventory else "N  Add SSH host"

    def toggle_available(self):
        if len(self.selected) == len(self.available):
            self.deselect_all()
        else:
            for name in self.available:
                self.select(name)


class JobGrid(DataTable):
    def __init__(self):
        super().__init__(id="jobs", cursor_type="row", zebra_stripes=True)
        self.history = {}
        self.ids = []
        self.filter_name = "All jobs"
        self.layout_width = 0
        self.palette = {}

    @property
    def current_job(self):
        if self.cursor_row >= len(self.ids):
            return None
        return self.history[self.ids[self.cursor_row]]

    def next_filter(self):
        labels = list(FILTERS)
        self.filter_name = labels[(labels.index(self.filter_name) + 1) % len(labels)]

    def reload(self, state, colors, focus=None):
        current = self.current_job
        previous = focus or (current and current["id"])
        if focus:
            self.filter_name = "All jobs"
        history = {job["id"]: job for job in state["jobs"] if FILTERS[self.filter_name](job["status"])}
        ids = list(history)
        width = max(self.size.width, 45)
        rebuild = self.ids != ids or self.layout_width != width or self.palette != colors
        if rebuild:
            self.clear(columns=True)
            self.layout_width = width
            self.palette = colors
            sizes = {"Host": min(21, max(10, width // 5)), "Job": 11, "Status": 11}
            if width >= 77:
                sizes["Submitted"] = 11
            sizes["Progress"] = max(10, width - sum(sizes.values()) - 2 * (len(sizes) + 1) - 2)
            for title, size in sizes.items():
                self.add_column(title, key=title, width=size)
        for name, job in history.items():
            if not rebuild and self.history.get(name) == job:
                continue
            cells = self.job_cells(job, width)
            if rebuild:
                self.add_row(*cells.values(), key=name)
            else:
                for key, cell in cells.items():
                    self.update_cell(name, key, cell)
        self.ids = ids
        self.history = history
        if ids and (rebuild or focus):
            self.move_cursor(row=ids.index(previous) if previous in ids else 0, animate=False)

    def job_cells(self, job, width):
        state = job["status"]
        if state in RETRYABLE:
            color = "red"
        elif state in {"paused", "pausing"}:
            color = "amber"
        elif state in {"aborted", "queued"}:
            color = "muted"
        else:
            color = "green" if state == "succeeded" else "blue"
        label = "Setup" if job["kind"] == "setup" else KINDS[job["kind"]]
        if job["attempt"] > 1:
            label += f" #{job['attempt']}"
        cells = {
            "Host": Text(job["host"], no_wrap=True, overflow="ellipsis"),
            "Job": Text(label, no_wrap=True),
            "Status": Text(state.title(), style=self.palette[color], no_wrap=True),
        }
        if width >= 77:
            cells["Submitted"] = (
                datetime.fromisoformat(job["created_at"]).astimezone().strftime("%m-%d %H:%M")
            )
        progress = job["detail"].partition("\n")[0]
        if job["current"] is not None and job["total"] and not progress.startswith(str(job["current"]) + "/"):
            progress = f"{job['current']}/{job['total']}  {progress}"
        cells["Progress"] = Text(progress, no_wrap=True, overflow="ellipsis")
        return cells


class Transcript(Log):
    """Each page stays still until the operator returns to the latest output."""

    def __init__(self, center):
        super().__init__(id="log", highlight=False, auto_scroll=False)
        self.center = center
        self.identifier = None
        self.following = True
        self.page = None
        self.finished = False
        self.serial = 0

    def show_job(self, job, *, empty=""):
        name = job and job["id"]
        if self.identifier != name:
            self.serial += 1
            self.identifier = name
            self.page = None
            self.following = True
            self.finished = False
            self.clear()
        if not job:
            if self.line_count == 0 or self.lines[0] != empty:
                self.clear().write(empty)
            return
        if self.following and not self.finished:
            if self.page and self.page["text"] and not self.is_vertical_scroll_end:
                self.following = False
            else:
                self.fetch(job, {})

    def navigate(self, job, direction):
        if not job:
            return
        query = {}
        if direction == "earlier":
            if not self.page or not self.page["start"]:
                return
            query = {"before": self.page["start"]}
        elif direction == "later":
            if not self.page or not self.page["more"]:
                return
            query = {"after": self.page["end"]}
        self.following = not query
        self.finished = False
        self.fetch(job, query)

    @work(group="read-log", exclusive=True)
    async def fetch(self, job, query):
        serial = self.serial
        try:
            page = await asyncio.to_thread(self.center.logs, job["id"], **query)
        except (OSError, ValueError, RuntimeError) as error:
            if serial == self.serial:
                self.clear().write(str(error))
                self.page = None
            return
        if serial != self.serial:
            return
        self.finished = job["status"] in TERMINAL
        if page != self.page:
            self.page = page
            message = "No output was recorded." if self.finished else "Waiting for output…"
            self.clear().write(page["text"] or message, scroll_end=self.following)
            if self.following:
                self.call_after_refresh(self.scroll_end, animate=False, x_axis=False)
            else:
                self.scroll_home(animate=False)
        elif self.following:
            self.scroll_end(animate=False, x_axis=False)
