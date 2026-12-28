"""Use the web client's exact palettes, keeping terminal preferences local."""

import json
from importlib.resources import files

from textual.theme import Theme

from ..common.records import atomic_bytes, bounded_regular_file

PALETTES = json.loads(files("lurker_build.center").joinpath("themes.json").read_text())
DEFAULT = "material-dark"


def register(app):
    for name, colors in PALETTES.items():
        app.register_theme(
            Theme(
                name=name,
                primary=colors["accent"],
                secondary=colors["muted"],
                accent=colors["accent"],
                foreground=colors["text"],
                background=colors["bg"],
                surface=colors["surface"],
                panel=colors["raised"],
                success=colors["good"],
                warning=colors["warn"],
                error=colors["bad"],
                dark=colors["dark"],
                variables={
                    "line": colors["line"],
                    "muted": colors["muted"],
                    "log": colors["log"],
                    "on-accent": colors["onAccent"],
                    "text": colors["text"],
                    "border": colors["line"],
                    "border-blurred": colors["line"],
                    "footer-background": colors["surface"],
                    "footer-key-foreground": colors["accent"],
                },
            )
        )


def saved(path):
    try:
        name = bounded_regular_file(path, 64).decode().strip()
        if name in PALETTES:
            return name
    except (OSError, ValueError):
        pass
    return DEFAULT


def save(path, name):
    if name not in PALETTES or path.is_symlink():
        raise ValueError("Invalid terminal theme or preference file")
    atomic_bytes(path, (name + "\n").encode())
