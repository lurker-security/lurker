"""Terminal dialogs for private inventory edits and confirmation."""

import asyncio
from typing import ClassVar

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Select, Static

from .widgets import ERRORS, Table, text


class Popup(ModalScreen):
    BINDINGS: ClassVar = [("escape", "cancel", "Back")]

    @on(Button.Pressed, "#cancel")
    def action_cancel(self):
        self.dismiss(None)

    def problem(self, message):
        self.query_one("#problem", Static).update(text(message))


class Setup(Popup):
    BINDINGS: ClassVar = [("f5", "reload", "Check for inventory")]

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog"):
            yield Static("Set up the coordinator", classes="heading")
            yield Static(
                "Use the private directory that contains your published packages. A missing directory will be created.\n"
            )
            yield Static("Coordinator workspace")
            yield Input(
                placeholder="/srv/build/lurker/workspace", id="workspace-root", max_length=4096, compact=True
            )
            yield Static("Parallel hosts (1–11)")
            yield Input("11", type="integer", id="parallel", compact=True)
            yield Static("Private site file")
            yield Static(text(self.app.center.config))
            yield Static("Already have a site file? Copy it here and press F5.")
            yield Static("", id="problem")
            with Horizontal(classes="buttons"):
                yield Button("Esc Exit", id="cancel", compact=True)
                yield Button("Create inventory", id="create", variant="primary", compact=True)

    def on_mount(self):
        self.query_one("#workspace-root").focus()

    async def action_reload(self):
        try:
            await asyncio.to_thread(self.app.center.site)
        except ERRORS as error:
            self.problem(error)
            return
        self.dismiss(True)

    @on(Input.Submitted)
    @on(Button.Pressed, "#create")
    async def create_inventory(self):
        root = self.query_one("#workspace-root", Input).value.strip()
        parallel = self.query_one("#parallel", Input).value
        if not parallel.isdecimal():
            self.problem("Enter a number of parallel hosts between 1 and 11.")
            return
        try:
            await asyncio.to_thread(self.app.center.setup, root, int(parallel))
        except ERRORS as error:
            self.problem(error)
            return
        self.dismiss(True)


class HostForm(Popup):
    def __init__(self, action, data, host=None):
        super().__init__()
        self.operation = action
        self.data = data
        self.host = host or {}

    def compose(self) -> ComposeResult:
        host = self.host
        remove = self.operation == "remove"
        title = {"add": "Add SSH host", "edit": "Edit SSH host", "remove": "Remove SSH host"}[self.operation]
        with VerticalScroll(classes="dialog"):
            yield Static(title, classes="heading")
            if remove:
                yield Static(text(f"Remove {host['id']} ({host['ssh']})? Keep its files and job history."))
            else:
                yield Static("Host ID")
                yield Input(
                    host.get("id", ""), id="host-id", max_length=40, compact=True, disabled=bool(host)
                )
                yield Static("Platform")
                yield Select(
                    [(title, key) for key, title in self.data["targets"].items()],
                    value=host.get("target", Select.NULL),
                    id="target",
                    prompt="Select a platform",
                    disabled=bool(host),
                    compact=True,
                )
                yield Static("OpenSSH alias or user@host")
                yield Input(host.get("ssh", ""), id="ssh", max_length=512, compact=True)
                yield Static("Dedicated remote workspace")
                yield Input(
                    host.get("output_root", ""),
                    placeholder="/srv/build/lurker/workspace",
                    id="remote-path",
                    max_length=512,
                    compact=True,
                )
                yield Checkbox(
                    "Run tests in the login home",
                    value=host.get("test_in_home", False),
                    id="home",
                    compact=True,
                )
            yield Static("", id="problem")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel", compact=True)
                yield Button(
                    "Remove" if remove else "Save host",
                    id="save",
                    variant="error" if remove else "primary",
                    compact=True,
                )

    @on(Button.Pressed, "#save")
    async def save_host(self):
        fields = {}
        name = self.host.get("id")
        if self.operation != "remove":
            name = self.query_one("#host-id", Input).value.strip()
            target = self.query_one("#target", Select).value
            if target == Select.NULL:
                self.problem("Choose a platform.")
                return
            fields = {
                "target": target,
                "ssh": self.query_one("#ssh", Input).value.strip(),
                "output_root": self.query_one("#remote-path", Input).value.strip(),
                "test_in_home": self.query_one("#home", Checkbox).value,
            }
        try:
            await asyncio.to_thread(
                self.app.center.update_host, self.operation, name, fields, self.data["revision"]
            )
        except ERRORS as error:
            self.problem(error)
            return
        self.dismiss(name)


class Inventory(Popup):
    BINDINGS: ClassVar = [
        ("a", "edit('add')", "Add"),
        ("e", "edit('edit')", "Edit"),
        ("d", "edit('remove')", "Remove"),
        ("f5", "reload", "Refresh"),
    ]

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="workspace"):
            yield Static("SSH hosts", classes="heading")
            yield Table("inventory")
            yield Static("", id="problem")
            with Horizontal(classes="buttons"):
                yield Button("Esc Back", id="cancel", compact=True)
                yield Button("A Add", id="add", variant="primary", compact=True)
                yield Button("E Edit", id="edit", compact=True)
                yield Button("D Remove", id="remove", compact=True)

    async def on_mount(self):
        self.data = None
        await self.action_reload()
        self.query_one("#inventory").focus()

    async def action_reload(self):
        try:
            self.data = await asyncio.to_thread(self.app.center.overview)
        except ERRORS as error:
            self.problem(error)
            self.data = None
            return
        self.query_one("#inventory", Table).populate(
            ("Host", "Platform", "SSH alias", "Status", "Remote workspace"),
            [
                (
                    h["id"],
                    (
                        text(h["id"]),
                        h["platform"],
                        text(h["ssh"]),
                        "Reserved ↵" if h["reserved_by"] else "Idle",
                        text(h["output_root"]),
                    ),
                )
                for h in self.data["hosts"]
            ],
        )
        self.problem("" if self.data["hosts"] else "Press A to add your first SSH host.")

    @on(Button.Pressed, "#add")
    @on(Button.Pressed, "#edit")
    @on(Button.Pressed, "#remove")
    def edit_button(self, event):
        self.action_edit(event.button.id)

    @on(Table.RowSelected, "#inventory")
    def edit_row(self):
        self.action_edit("open")

    def action_edit(self, operation):
        if not self.data:
            return
        host = None
        if operation != "add":
            selected = self.query_one("#inventory", Table).current()
            host = next((h for h in self.data["hosts"] if h["id"] == selected), None)
            if not host:
                self.problem("Select a host.")
                return
            if host["reserved_by"]:
                if operation == "open":
                    self.app.open_job(host["reserved_by"], self.after_edit)
                else:
                    self.problem("This host is reserved. Press Enter to review its job.")
                return
            if operation == "open":
                operation = "edit"
        self.app.push_screen(HostForm(operation, self.data, host), self.after_edit)

    async def after_edit(self, name):
        await self.action_reload()
        table = self.query_one("#inventory", Table)
        if name in table.rows:
            table.move_cursor(row=table.get_row_index(name))
        table.focus()
