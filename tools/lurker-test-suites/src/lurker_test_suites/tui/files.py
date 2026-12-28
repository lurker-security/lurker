"""Local package selection for named SSH hosts. Keep paths in this client only."""

import asyncio
import os
import stat
from pathlib import Path
from typing import ClassVar

from lurker_lab.suites.build_files import check_file
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, Select, Static

from .dialogs import Popup
from .widgets import ERRORS, Table, build_label, text


def listing(folder, suffix):
    """List only the current level. Never follow links while browsing."""
    folders, packages = [], []
    with os.scandir(folder) as entries:
        for item in entries:
            if not item.name.isprintable():
                continue
            if item.is_dir(follow_symlinks=False):
                folders.append(item.name)
            elif item.name.endswith(suffix) and item.is_file(follow_symlinks=False):
                packages.append(item.name)
    rows = [("..", ("Folder", "↑  Parent directory"))] if folder.parent != folder else []
    rows.extend((name, ("Folder", text(name + "/"))) for name in sorted(folders))
    rows.extend((name, ("Package", text(name))) for name in sorted(packages))
    return rows


class PackagePath(Popup):
    def __init__(self, host, suffix, folder, path):
        super().__init__()
        self.host = host
        self.suffix = suffix
        self.folder = folder
        self.initial = path

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog file-picker"):
            yield Static(text(f"Build file for {self.host['id']}   ·   {self.suffix}"), classes="heading")
            yield Static("Enter a file or folder path. Tab to browse, then Enter to open.")
            yield Input(str(self.initial or ""), placeholder="Local path", id="package-path", compact=True)
            yield Static("", id="folder")
            yield Table("entries")
            yield Static("", id="problem")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel", compact=True)
                yield Button("Open path", id="open-path", variant="primary", compact=True)

    async def on_mount(self):
        self.query_one(Input).focus()
        await self.open(self.folder, initial=True)

    @on(Input.Submitted)
    @on(Button.Pressed, "#open-path")
    async def enter_path(self):
        try:
            path = Path(self.query_one(Input).value).expanduser()
        except ERRORS as error:
            self.problem(error)
            return
        await self.open(Path(os.path.abspath(self.folder / path)))

    @on(Table.RowSelected)
    async def enter_row(self, event):
        name = event.row_key.value
        await self.open(self.folder.parent if name == ".." else self.folder / name)

    async def open(self, path, initial=False):
        try:
            if not initial and not stat.S_ISDIR(path.lstat().st_mode):
                check_file(self.host["target"], path)
                self.dismiss(path)
                return
            rows = await asyncio.to_thread(listing, path, self.suffix)
        except ERRORS as error:
            self.problem(error)
            return
        self.folder = path
        self.query_one("#folder", Static).update(text(path))
        table = self.query_one(Table)
        table.populate(("Type", "Name"), rows)
        self.problem("")
        if not initial:
            self.query_one(Input).value = ""
            table.focus()


class BuildFiles(Popup):
    BINDINGS: ClassVar = [("delete", "remove", "Remove file")]

    def __init__(self, data, files, build):
        super().__init__()
        self.data = data
        self.hosts = {h["id"]: h for h in data["hosts"]}
        self.files = dict(files)
        self.build = build
        self.folder = Path.cwd()

    def compose(self) -> ComposeResult:
        options = [(build_label(item["id"]), item["id"]) for item in self.data["builds"]]
        with Vertical(classes="dialog file-picker"):
            yield Static("Build files", classes="heading")
            yield Static("Enter chooses a package. Delete clears the selection.")
            yield Table("file-hosts")
            yield Static("", id="file-detail")
            yield Static("Other hosts")
            yield Select(
                [("Files only", ""), *options],
                value=self.build if self.files and self.build else "",
                allow_blank=False,
                disabled=not options,
                id="fallback",
                compact=True,
            )
            with Horizontal(classes="buttons"):
                yield Button("Choose", id="pick-file", compact=True)
                yield Button("Remove", id="remove-file", compact=True)
                yield Button("Cancel", id="cancel", compact=True)
                yield Button("Apply", id="apply-files", variant="primary", compact=True)

    def on_mount(self):
        self.populate()
        self.query_one(Table).focus()

    def populate(self):
        rows = []
        for name, host in self.hosts.items():
            suffix = self.data["package_suffixes"][host["target"]]
            value = self.files[name].name if name in self.files else "—"
            rows.append(
                (
                    name,
                    (
                        text(name),
                        text(host["platform"]),
                        suffix,
                        text("Reserved" if host["reserved_by"] else value),
                    ),
                )
            )
        self.query_one(Table).populate(("Host", "Platform", "Format", "Build file"), rows)
        self.describe()

    @on(Table.RowHighlighted)
    def describe(self):
        name = self.query_one(Table).current()
        self.query_one("#pick-file", Button).disabled = not name or bool(self.hosts[name]["reserved_by"])
        self.query_one("#remove-file", Button).disabled = name not in self.files
        self.query_one("#file-detail", Static).update(text(self.files.get(name, "")))

    @on(Button.Pressed, "#remove-file")
    def action_remove(self):
        self.files.pop(self.query_one(Table).current(), None)
        self.populate()

    @on(Table.RowSelected)
    @on(Button.Pressed, "#pick-file")
    def choose(self):
        name = self.query_one(Table).current()
        if not name or self.hosts[name]["reserved_by"]:
            return
        host = self.hosts[name]
        suffix = self.data["package_suffixes"][host["target"]]
        path = self.files.get(name)

        def save(selected):
            if selected:
                self.files[name] = selected
                self.folder = selected.parent
                self.call_after_refresh(self.populate)
            self.query_one(Table).focus()

        self.app.push_screen(PackagePath(host, suffix, path.parent if path else self.folder, path), save)

    @on(Button.Pressed, "#apply-files")
    def apply_files(self):
        fallback = self.query_one("#fallback", Select).value
        if not self.files:
            fallback = self.build or next((item["id"] for item in self.data["builds"]), None)
        self.dismiss((self.files, fallback or None))
