"""Release inputs from the selected checkout or the Build worker archive."""

from importlib.resources import files
from pathlib import Path
import re

from .records import load_json


DIRECTORY = "tools/lurker-build/src/lurker_build/common/dependencies"


# Pre-split product commits carry their own release pins at the original path.
LEGACY_DIRECTORY = "tools/common/src/lurker_lab/common/dependencies"


def inputs(name, source_root=None):
    """Read a component manifest without executing code from a checkout."""
    root = (Path(source_root) / DIRECTORY if source_root is not None
            else files("lurker_build.common").joinpath("dependencies"))
    if source_root is not None and not root.is_dir() and not (Path(source_root) / "tools/lurker-build").exists():
        root = Path(source_root) / LEGACY_DIRECTORY
    return load_json(root.joinpath(name + ".json").read_bytes())


def check_release(profile, identity):
    """Match the native release or rolling distribution selected for this target."""
    release = identity.distribution_release if identity.system == "Linux" else identity.release
    if profile["id"] != identity.host_id or not re.fullmatch(profile["release_pattern"], release):
        raise ValueError(f"{identity.host_id}: release {release} does not match the target profile")
