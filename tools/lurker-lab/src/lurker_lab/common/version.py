"""Bind installed tooling to the Git revision used to build its wheel."""

from importlib.resources import files
import json
from pathlib import Path
import subprocess


def tools_identity():
    embedded = files("lurker_lab").joinpath("_build.json")
    if embedded.is_file():
        return json.loads(embedded.read_text())
    package = Path(__file__).resolve().parents[1]
    try:
        root = subprocess.check_output(["git", "-C", str(package), "rev-parse", "--show-toplevel"], text=True).strip()
        relative = str(package.parents[1].relative_to(root))
        dirty = subprocess.check_output(["git", "-C", root, "status", "--porcelain", "--", relative], text=True)
        if dirty:
            raise ValueError("commit the tool sources before dispatch")
        commit = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
        tree = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD^{tree}"], text=True).strip()
        return {"schema": 1, "commit": commit, "tree": tree}
    except subprocess.CalledProcessError as error:
        raise ValueError("installed tool package has no build revision record") from error
