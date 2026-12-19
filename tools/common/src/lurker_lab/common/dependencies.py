"""Release inputs from the selected checkout or the installed lab tool."""

from importlib.resources import files
from pathlib import Path

from .records import load_json


DIRECTORY = "tools/common/src/lurker_lab/common/dependencies"


def inputs(name, source_root=None):
    """Read a component manifest without executing code from a checkout."""
    root = (Path(source_root) / DIRECTORY if source_root is not None
            else files("lurker_lab.common").joinpath("dependencies"))
    return load_json(root.joinpath(name + ".json").read_bytes())
