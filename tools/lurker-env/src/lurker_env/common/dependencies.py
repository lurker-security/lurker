"""Release inputs from the selected checkout or the installed lab tool."""

from importlib.resources import files
from pathlib import Path
import re

from .records import load_json


DIRECTORY = "tools/lurker-env/src/lurker_env/common/dependencies"
PREVIOUS_DIRECTORY = "tools/common/src/lurker_lab/common/dependencies"


def checkout_dependencies(source):
    """Older product revisions store their release inputs beside the lab tools."""
    tools = Path(source) / "tools"
    if not (tools / "lurker-env").exists() and (tools / "environment").is_dir():
        return PREVIOUS_DIRECTORY
    return DIRECTORY


def inputs(name, source_root=None):
    """Read a component manifest without executing code from a checkout."""
    root = (Path(source_root) / checkout_dependencies(source_root) if source_root is not None
            else files("lurker_env.common").joinpath("dependencies"))
    return load_json(root.joinpath(name + ".json").read_bytes())


def check_release(profile, identity):
    """Match the native release or rolling distribution selected for this target."""
    release = identity.distribution_release if identity.system == "Linux" else identity.release
    if profile["id"] != identity.host_id or not re.fullmatch(profile["release_pattern"], release):
        raise ValueError(f"{identity.host_id}: release {release} does not match the target profile")
