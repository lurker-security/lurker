"""Shared colors, with independent per-inventory terminal preferences."""

import json
from pathlib import Path

from textual.theme import Theme

from lurker_env.common.records import atomic_bytes

PALETTES = json.loads((Path(__file__).resolve().parents[3] / "conf/themes.json").read_text("utf-8"))
DEFAULT = "material-dark"


def themes():
    for name, palette in PALETTES.items():
        yield Theme(
            name="lurker-" + name,
            dark=palette["dark"],
            primary=palette["accent"],
            secondary=palette["blue"],
            accent=palette["accent"],
            foreground=palette["text"],
            background=palette["background"],
            surface=palette["surface"],
            panel=palette["elevated"],
            success=palette["green"],
            warning=palette["amber"],
            error=palette["red"],
            variables={
                "subtle": palette["muted"],
                "edge": palette["border"],
                "on-brand": palette["onAccent"],
                "log-base": palette["terminal"],
                "log-text": palette["output"],
                "log-accent": palette["highlight"],
            },
        )


def preference_path(site):
    return site.with_name(f".{site.name}.tui-theme")


def preferred(site):
    path = preference_path(site)
    try:
        if not path.is_symlink() and path.is_file() and path.stat().st_size < 64:
            name = path.read_text("utf-8").strip()
            if name in PALETTES:
                return name
    except (OSError, UnicodeError):
        pass
    return DEFAULT


def save_theme(site, name):
    if name not in PALETTES:
        raise ValueError("Unknown theme")
    atomic_bytes(preference_path(site), (name + "\n").encode())
