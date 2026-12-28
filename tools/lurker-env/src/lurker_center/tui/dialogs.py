"""Keyboard and pointer forms. Each mutation uses the revision shown when opened."""

import asyncio

from rich.text import Text
from textual import on
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Label, OptionList, Select, Static
from textual.widgets.option_list import Option

from ..jobs import KINDS
from .appearance import PALETTES

PLATFORMS = {
    "archlinux": "Arch Linux",
    "debian": "Debian",
    "ubuntu": "Ubuntu",
    "fedora": "Fedora",
    "opensuse": "openSUSE",
    "gentoo": "Gentoo",
    "freebsd": "FreeBSD",
    "netbsd": "NetBSD",
    "openbsd": "OpenBSD",
    "dragonflybsd": "DragonFly BSD",
    "macos": "macOS",
}


def address(host):
    login = host["user"] + "@" if host["user"] else ""
    target = host["ssh"]
    if host["port"]:
        target = f"[{target}]" if ":" in target else target
        target += ":" + str(host["port"])
    return login + target


def button(title, name, *, variant="default"):
    return Button(title, id=name, variant=variant, compact=True, flat=True)


class Dialog(ModalScreen):
    BINDINGS = [("escape", "cancel", "Cancel")]
    CSS_PATH = "dialogs.tcss"
    title_text = ""
    submit_label = ""
    variant = "primary"
    saving = False

    def compose(self):
        with Vertical(classes="dialog"):
            yield Label(self.title_text, classes="title", markup=False)
            with VerticalScroll(classes="body"):
                yield from self.fields()
            yield Static("", id="form-error", markup=False)
            with Horizontal(classes="actions"):
                yield button("Cancel" if self.submit_label else "Close", "cancel")
                if self.submit_label:
                    yield button(self.submit_label, "submit", variant=self.variant)

    @on(Button.Pressed, "#cancel")
    def action_cancel(self):
        if not self.saving:
            self.dismiss(None)

    @on(Button.Pressed, "#submit")
    async def save(self):
        if self.saving:
            return
        error = self.query_one("#form-error", Static)
        submit = self.query_one("#submit", Button)
        self.saving = True
        submit.disabled = True
        try:
            result = await self.commit()
        except (ValueError, OSError, RuntimeError) as exc:
            error.update(str(exc))
            error.display = True
            self.saving = False
            submit.disabled = False
            return
        self.dismiss(result)


class ThemePicker(Dialog):
    title_text = "Appearance"

    def __init__(self, selected):
        super().__init__()
        self.selected = selected

    def fields(self):
        options = []
        for key, palette in PALETTES.items():
            label = Text("● ", style=palette["accent"])
            label.append(palette["name"], style="bold" if key == self.selected else "")
            options.append(Option(label, id=key))
        yield OptionList(*options, id="themes")

    def on_mount(self):
        options = self.query_one("#themes", OptionList)
        options.highlighted = list(PALETTES).index(self.selected)
        options.focus()

    @on(OptionList.OptionSelected)
    def choose(self, event):
        self.dismiss(event.option.id)


class Info(Dialog):
    def __init__(self, title, body):
        super().__init__()
        self.title_text = title
        self.body = body

    def fields(self):
        yield Static(self.body, markup=False)


class Confirm(Info):
    def __init__(self, title, message, label, callback, *, danger=False):
        super().__init__(title, message)
        self.submit_label = label
        self.variant = "error" if danger else "primary"
        self.callback = callback

    async def commit(self):
        return await asyncio.to_thread(self.callback)


class HostEditor(Dialog):
    def __init__(self, center, state, host=None):
        super().__init__()
        self.center = center
        self.state = state
        self.host = host
        self.title_text = "Edit SSH host" if host else "Add SSH host"
        self.submit_label = "Save changes" if host else "Add host"

    def fields(self):
        host = self.host or {}

        def field(key, hint="", **kwargs):
            value = host.get(key)
            return Input(str(value) if value else "", placeholder=hint, compact=True, id=key, **kwargs)

        with Horizontal(classes="form-row"):
            yield Label("Host ID")
            yield field("id", "build-01", disabled=bool(self.host))
        with Horizontal(classes="form-row"):
            yield Label("Platform")
            yield Select(
                [(PLATFORMS[p], p) for p in self.state["profiles"]],
                prompt="Select platform",
                value=host.get("platform", Select.NULL),
                id="platform",
                compact=True,
            )
        for label, key, hint in (
            ("SSH address", "ssh", "Alias, hostname or IP address"),
            ("SSH user", "user", "SSH default"),
            ("Port", "port", "SSH default"),
            ("Remote workspace", "output_root", "Site default"),
            ("Build jobs", "build_jobs", "Site default"),
        ):
            with Horizontal(classes="form-row"):
                yield Label(label)
                yield field(key, hint, restrict=r"[0-9]*" if key in {"port", "build_jobs"} else None)

    def on_mount(self):
        self.query_one("#ssh" if self.host else "#id", Input).focus()

    @on(Input.Submitted)
    async def submit_field(self):
        await self.save()

    async def commit(self):
        def text(key):
            return self.query_one("#" + key, Input).value.strip()

        name = text("id")
        platform = self.query_one("#platform", Select).value
        if not name or not text("ssh") or platform is Select.NULL:
            raise ValueError("Enter a host ID, platform and SSH address.")
        fields = {
            "ssh": text("ssh"),
            "user": text("user"),
            "platform": platform,
            "port": int(text("port")) if text("port") else None,
        }
        if text("output_root"):
            fields["output_root"] = text("output_root")
        if text("build_jobs"):
            fields["build_jobs"] = int(text("build_jobs"))
        if self.host:
            if not text("build_jobs") or not text("output_root"):
                raise ValueError("Enter a remote workspace and build job count.")
            fields = {k: v for k, v in fields.items() if self.host.get(k) != v}
        await asyncio.to_thread(
            self.center.update_host,
            "edit" if self.host else "add",
            name,
            fields,
            expected=self.state["revision"],
        )
        return name


class RunDialog(Dialog):
    title_text = "Run job"

    def __init__(self, center, state, targets):
        super().__init__()
        self.center = center
        self.state = state
        self.targets = list(targets)
        self.submit_label = f"Run on {len(targets)} " + ("host" if len(targets) == 1 else "hosts")

    def fields(self):
        yield Label("Job type")
        yield Select(
            [(label, key) for key, label in KINDS.items()],
            id="kind",
            allow_blank=False,
            value="doctor",
            compact=True,
        )
        yield Static(id="description", markup=False)
        yield Checkbox("Upgrade all system packages first", id="upgrade", compact=True)
        yield Label("Targets", classes="section-label")
        names = [
            host["id"] + "   " + address(host) for host in self.state["hosts"] if host["id"] in self.targets
        ]
        yield Static("\n".join(names), markup=False, id="targets")

    def on_mount(self):
        self.query_one("#kind").focus()

    @on(Select.Changed, "#kind")
    def describe(self, event):
        if event.value is Select.NULL:
            return
        text = {
            "doctor": "Check prerequisites without changing the host.",
            "ansible": "Install dependencies with the package playbook.",
            "setup": f"Run Ansible and prepare native tools for {self.state['source']}.",
        }[event.value]
        if event.value != "doctor":
            text += " Check site identities first. Only targets are changed."
        self.query_one("#description", Static).update(text)
        self.query_one("#upgrade").display = event.value != "doctor"

    async def commit(self):
        kind = self.query_one("#kind", Select).value
        upgrade = kind != "doctor" and self.query_one("#upgrade", Checkbox).value
        jobs = await asyncio.to_thread(
            self.center.submit, kind, self.targets, upgrade=upgrade, expected=self.state["revision"]
        )
        return jobs[0]["id"]
