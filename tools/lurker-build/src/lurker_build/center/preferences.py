"""Private color preferences for the two command center clients."""

import json
from importlib.resources import files

from ..common.records import atomic_bytes, bounded_regular_file

PALETTES = json.loads(files("lurker_build.center").joinpath("themes.json").read_text())
DEFAULT = "material-dark"


def saved(path):
    try:
        name = bounded_regular_file(path, 64).decode().strip()
        if name in PALETTES:
            return name
    except (OSError, ValueError):
        pass
    return DEFAULT


def save(path, name):
    if not isinstance(name, str) or name not in PALETTES or path.is_symlink():
        raise ValueError("Invalid theme or preference file")
    atomic_bytes(path, (name + "\n").encode())
