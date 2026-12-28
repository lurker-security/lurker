"""Keyboard and pointer accessible terminal dialogs."""

import asyncio
import subprocess
from typing import ClassVar

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Select, Static

from ..common.console import clean

ERRORS = (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError)


class Dialog(ModalScreen[bool]):
    BINDINGS: ClassVar = [("escape", "cancel", "Cancel")]
    DEFAULT_CSS = """
    Dialog { align: center middle; background: $background 70%; }
    Dialog > .box {
        background: $surface; width: 60; max-width: 96%; height: auto;
        max-height: 100%; border: round $primary; padding: 0 2;
    }
    Dialog .heading { text-style: bold; margin-bottom: 1; color: $primary; }
    Dialog .buttons { height: 1; margin: 1 0; align-horizontal: right; }
    Dialog Button { margin-left: 1; min-width: 12; }
    Dialog .explanation { margin-bottom: 1; }
    Dialog #dialog-error { color: $error; height: auto; }
    Dialog Input, Dialog Select { margin-bottom: 1; }
    """

    def action_cancel(self):
        self.dismiss(False)


class Confirm(Dialog):
    def __init__(self, title, reason, label):
        super().__init__()
        self.heading, self.reason, self.label = title, reason, label

    def compose(self) -> ComposeResult:
        with Vertical(classes="box"):
            yield Static(self.heading, classes="heading", markup=False)
            yield Static(self.reason, markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel", compact=True)
                yield Button(self.label, id="confirm", variant="error", compact=True)

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        self.dismiss(event.button.id == "confirm")


class HostEditor(Dialog):
    BINDINGS: ClassVar = [("ctrl+s", "save", "Save")]
    DEFAULT_CSS = """
    HostEditor .endpoint {height: 3;}
    HostEditor .alias {width: 1fr;}
    HostEditor .port {margin-left: 2; width: 12;}
    """

    def __init__(self, center, data, host=None):
        super().__init__()
        self.center, self.host = center, host
        self.version = data["config_version"]
        configured = {h["id"] for h in data["hosts"]}
        self.targets = {
            t["id"]: t
            for t in data["targets"]
            if t["id"] not in configured or (host and host["id"] == t["id"])
        }
        self.saving = False

    def compose(self) -> ComposeResult:
        host = self.host or {}
        target = host.get("id") or ("debian" if "debian" in self.targets else next(iter(self.targets)))
        fields = host or self.targets[target]
        with VerticalScroll(classes="box"):
            yield Static("Edit SSH host" if host else "Add SSH host", classes="heading")
            yield Static("Target platform")
            yield Select(
                [(t["label"], key) for key, t in self.targets.items()],
                value=target,
                allow_blank=False,
                disabled=bool(host),
                id="platform",
                compact=True,
            )
            with Horizontal(classes="endpoint"):
                with Vertical(classes="alias"):
                    yield Static("SSH alias or user@host")
                    yield Input(value=host.get("ssh", ""), placeholder="builder@host", id="ssh", compact=True)
                with Vertical(classes="port"):
                    yield Static("Port")
                    yield Input(
                        value=str(host.get("port") or ""),
                        placeholder="Auto",
                        type="integer",
                        id="port",
                        compact=True,
                    )
            yield Static("Remote workspace")
            yield Input(value=fields["output_root"], id="workspace", compact=True)
            yield Static("Parallel compiler jobs")
            yield Input(value=str(host.get("build_jobs", 2)), type="integer", id="compiler", compact=True)
            yield Static("Uses your local OpenSSH configuration and known hosts.", classes="explanation")
            yield Static("", id="dialog-error", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel", compact=True)
                yield Button(
                    "Save changes" if host else "Add host", id="save", variant="primary", compact=True
                )

    def on_mount(self):
        self.query_one("#ssh" if self.host else "#platform").focus()

    def on_select_changed(self, event: Select.Changed):
        if not self.host and event.value in self.targets:
            self.query_one("#workspace", Input).value = self.targets[event.value]["output_root"]

    async def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id == "save":
            await self.action_save()
        else:
            self.action_cancel()

    async def on_input_submitted(self, event: Input.Submitted):
        event.stop()
        await self.action_save()

    async def action_save(self):
        if self.saving:
            return
        self.saving = True

        def value(name):
            return self.query_one("#" + name, Input).value.strip()

        try:
            target = self.query_one("#platform", Select).value
            if not value("ssh"):
                raise ValueError("Enter an SSH alias or user@host.")
            if not value("compiler").isdecimal() or value("port") and not value("port").isdecimal():
                raise ValueError("Use numbers for the port and compiler jobs.")
            fields = {
                "ssh": value("ssh"),
                "port": int(value("port")) if value("port") else None,
                "output_root": value("workspace"),
                "build_jobs": int(value("compiler")),
            }
            await asyncio.to_thread(
                self.center.edit, "edit" if self.host else "add", target, fields, expected=self.version
            )
        except ERRORS as error:
            self.query_one("#dialog-error", Static).update(clean(error))
        else:
            self.dismiss(True)
        finally:
            self.saving = False
