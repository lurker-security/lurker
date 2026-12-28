"""Formatting and controls used by the terminal views."""

import json
import subprocess
from datetime import datetime
from pathlib import Path

from rich.text import Text
from textual.theme import Theme
from textual.widgets import DataTable

from ..history import FINISHED, printable

THEMES = json.loads((Path(__file__).resolve().parents[3] / "conf/themes.json").read_text())
ERRORS = (OSError, ValueError, TypeError, RuntimeError, KeyError, RecursionError, subprocess.SubprocessError)


def theme(key):
    palette = THEMES[key]
    return Theme(
        name="lts-" + key,
        primary=palette["accent"],
        accent=palette["accent"],
        secondary=palette["muted"],
        background=palette["background"],
        surface=palette["surface"],
        panel=palette["raised"],
        foreground=palette["text"],
        warning=palette["warning"],
        error=palette["danger"],
        success=palette["success"],
        dark=palette["mode"] == "dark",
        variables={"button-color-foreground": palette["onAccent"]},
    )


def text(value):
    """Treat inventory, report and SSH text as literal content, never Rich markup."""
    return Text(printable(value))


def time_label(value):
    return datetime.fromisoformat(value).astimezone().strftime("%b %d %H:%M")


def build_label(value):
    return value[6:14] + " " + value[15:17] + ":" + value[17:19] + "Z " + value[23:30]


def busy(job):
    return job["status"] not in FINISHED or job.get("recovery_required")


def status_text(job, palette):
    status = job.get("host_status", job["status"])
    if status == "passed":
        color = "success"
    elif status == "failed":
        color = "danger"
    elif status in ("incomplete", "interrupted", "paused", "pausing", "aborting"):
        color = "warning"
    elif status in ("aborted", "queued"):
        color = "muted"
    else:
        color = "accent"
    line = Text("● " + status.capitalize(), style=palette[color])
    if job.get("host_status"):
        line.append(" · round " + job["status"], style=palette["muted"])
    return line


class Table(DataTable):
    def __init__(self, name, *, cells=False):
        super().__init__(
            id=name,
            zebra_stripes=True,
            cursor_type="cell" if cells else "row",
            fixed_columns=1,
            show_row_labels=False,
        )

    def current(self):
        if self.row_count:
            return self.coordinate_to_cell_key(self.cursor_coordinate).row_key.value
        return None

    def populate(self, headers, rows):
        key = self.current()
        column = self.cursor_column
        self.clear(columns=True)
        self.add_columns(*headers)
        selected = 0
        for index, (identifier, values) in enumerate(rows):
            self.add_row(*values, key=identifier)
            if identifier == key:
                selected = index
        if self.row_count:
            self.move_cursor(row=selected, column=min(column, len(headers) - 1))
