"""Select independent host/variant pairs with a fixed test column."""

import asyncio
from typing import ClassVar

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, Static

from .dialogs import Popup
from .launch import Review, selected_packages
from .widgets import ERRORS, THEMES, Table, text


class Matrix(Popup):
    BINDINGS: ClassVar = [
        ("space", "toggle('cell')", "Toggle"),
        ("r", "toggle('row')", "Row"),
        ("c", "toggle('column')", "Column"),
        ("a", "toggle('all')", "Visible"),
        ("slash", "filter", "Filter"),
        ("ctrl+r", "review", "Run selected"),
    ]

    def __init__(self, selection, label):
        super().__init__()
        self.selection = selection
        self.ready = bool(selection["build"] or selection.get("build_files"))
        self.label = label
        self.names = selection["hosts"]
        self.rows = {}
        self.filtered = []
        self.marks = set()

    def compose(self) -> ComposeResult:
        with Vertical(classes="workspace", id="matrix-view"):
            yield Static(text("Case matrix   /   " + self.label), classes="heading")
            yield Input(
                placeholder="/  Filter by case ID, label, backend or filesystem", id="filter", compact=True
            )
            yield Table("matrix", cells=True)
            yield Static("Loading cases…", id="description")
            yield Static(
                "Space toggle   R row   C column   A visible   ! excluded   — unavailable", id="matrix-keys"
            )
            yield Static("", id="problem")
            with Horizontal(classes="buttons"):
                yield Button("Esc Back", id="cancel", compact=True)
                yield Button("Clear", id="reset", compact=True)
                yield Button(
                    "Ctrl+R  Run selected", id="review", variant="primary", compact=True, disabled=True
                )

    @work(exclusive=True)
    async def on_mount(self):
        try:
            rows = await asyncio.to_thread(
                self.app.center.matrix, self.selection["campaign"], self.selection["expected"]
            )
        except ERRORS as error:
            self.problem(error)
            self.query_one("#description", Static).update("Reopen the matrix to refresh the selection.")
            return
        if not self.is_mounted:
            return
        self.rows = {row["variant"]: row for row in rows if any(name in row["cells"] for name in self.names)}
        self.populate()
        self.query_one("#matrix").focus()

    def action_filter(self):
        self.query_one("#filter").focus()

    @on(Input.Submitted, "#filter")
    def focus_table(self):
        self.query_one("#matrix").focus()

    def action_cancel(self):
        if self.focused is self.query_one("#filter"):
            self.focus_table()
        else:
            super().action_cancel()

    def cell(self, variant, name):
        cell = self.rows[variant]["cells"].get(name)
        if not cell:
            return " —"
        palette = THEMES[self.app.palette]
        if cell["excluded"]:
            return Text(" !", style=palette["warning"])
        if (name, variant) in self.marks:
            return Text(" ✓", style="bold " + palette["success"])
        return " ·"

    @on(Input.Changed, "#filter")
    def populate(self):
        table = self.query_one("#matrix", Table)
        old = table.current()
        col = max(1, table.cursor_column)
        table.clear(columns=True)
        table.add_column("Case and variant", width=min(38, max(20, self.size.width // 3)), key="__case")
        for name in self.names:
            table.add_column(text(name), key=name)
        search = self.query_one("#filter", Input).value.strip().lower()
        self.filtered = []
        for variant, row in self.rows.items():
            if search not in (variant + " " + row["label"]).lower():
                continue
            short = " · ".join(part for part in variant.split("/") if part not in {"none", "default", "cli"})
            table.add_row(text(short), *(self.cell(variant, name) for name in self.names), key=variant)
            self.filtered.append(variant)
        if self.filtered:
            table.move_cursor(row=self.filtered.index(old) if old in self.filtered else 0, column=col)
        self.describe()

    @on(Table.CellHighlighted, "#matrix")
    def describe(self):
        table = self.query_one("#matrix", Table)
        variant = table.current()
        row = self.rows.get(variant)
        count = len(self.marks)
        hosts = len({name for name, _ in self.marks})
        self.query_one("#review", Button).disabled = not count or not self.ready
        detail = "No matching cases."
        if row:
            column = table.cursor_column
            detail = row["label"] + "   ·   " + variant
            if column:
                name = self.names[column - 1]
                cell = row["cells"].get(name)
                reason = cell["excluded"] if cell else "Unavailable on this target."
                detail = name + "   ·   " + (reason or detail)
        self.query_one("#description", Static).update(text(detail))
        message = f"{count} selected on {hosts} hosts   ·   {len(self.filtered)} visible rows"
        if not self.ready:
            message += "   ·   Choose a build or files on the overview to run."
        self.problem(message)

    @on(Table.CellSelected, "#matrix")
    def select_cell(self):
        self.action_toggle("cell")

    def action_toggle(self, scope):
        table = self.query_one("#matrix", Table)
        key = table.current()
        if not key:
            return
        column = table.cursor_column
        variants = self.filtered if scope in ("column", "all") else [key]
        names = self.names if scope in ("row", "all") or not column else [self.names[column - 1]]
        selected = {
            (name, variant)
            for variant in variants
            for name in names
            if (cell := self.rows[variant]["cells"].get(name)) and not cell["excluded"]
        }
        if selected <= self.marks:
            self.marks -= selected
        else:
            self.marks |= selected
        for name, variant in selected:
            table.update_cell(variant, name, self.cell(variant, name))
        self.describe()

    @on(Button.Pressed, "#reset")
    def reset_cells(self):
        self.marks.clear()
        self.populate()
        self.focus_table()

    @on(Button.Pressed, "#review")
    def action_review(self):
        if not self.marks or not self.ready:
            return
        matrix = {}
        for name, variant in sorted(self.marks):
            matrix.setdefault(name, []).append(variant)
        request = self.selection | {"hosts": list(matrix), "matrix": matrix}
        selected_packages(request, self.selection.get("build_files", {}))
        self.app.push_screen(Review(request, self.label), self.submitted)

    def submitted(self, jobs):
        if jobs:
            self.dismiss(jobs)
