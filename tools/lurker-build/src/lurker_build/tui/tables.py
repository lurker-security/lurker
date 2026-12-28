"""Keep row identity and focus stable when a polling update changes the tables."""

from datetime import datetime

from rich.text import Text

from .inspector import progress_text, status_text
from .themes import PALETTES


def row_id(table):
    if table.row_count and table.is_valid_coordinate(table.cursor_coordinate):
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
    return None


def populate(table, columns, rows, height=1):
    key = row_id(table)
    old = table.cursor_row
    selected = None
    with table.prevent(table.RowHighlighted):
        table.clear(columns=True)
        for label, width in columns:
            table.add_column(label, width=width)
        for index, (identifier, cells) in enumerate(rows):
            table.add_row(*cells, key=identifier, height=height)
            if key == identifier:
                selected = index
        if table.row_count:
            table.move_cursor(
                row=selected if selected is not None else min(table.row_count - 1, old), animate=False
            )


def targets(table, data, checked, theme, wide):
    colors = PALETTES[theme]
    names = {t["id"]: t["label"] for t in data["targets"]}
    rows = []
    for host in data["hosts"]:
        key = host["id"]
        selected = key in checked
        marker = "✓" if selected else "•" if host["busy"] else " "
        value = Text(f"[{marker}] ", style=colors["accent"] if selected else colors["muted"])
        value.append(names[key], style=colors["text"] if not host["busy"] else colors["muted"])
        if wide:
            value.append("\n    " + host["ssh"][:24], style=colors["muted"])
        rows.append((key, [value]))
    populate(table, [("Target", 29 if wide else 19)], rows, height=2 if wide else 1)


def jobs(table, data, selected_filter, theme, width):
    names = {t["id"]: t["label"] for t in data["targets"]}
    rows = []
    columns = [("Target", 13), ("State", 11), ("Steps", 14)]
    if width >= 96:
        columns.append(("Revision", 9))
    if width >= 112:
        columns.append(("Started", 12))
    if width >= 135:
        columns.append(("Detail", width - 116))
    for job in data["jobs"]:
        if selected_filter == "active" and not job["active"]:
            continue
        if selected_filter == "issues" and (job["active"] or job["status"] == "PASS"):
            continue
        cells = [Text(names[job["host"]]), status_text(job, theme), Text(progress_text(job))]
        if width >= 96:
            cells.append(Text(job["commit"][:8]))
        if width >= 112:
            when = datetime.fromisoformat(job["created"]).astimezone()
            cells.append(Text(when.strftime("%b %d %H:%M")))
        if width >= 135:
            cells.append(
                Text((job["problem"] or job["detail"]).split("\n")[0], no_wrap=True, overflow="ellipsis")
            )
        rows.append((job["id"], cells))
    populate(table, columns, rows)
