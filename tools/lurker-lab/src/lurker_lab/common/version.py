"""Bind installed tooling to the Git revision used to build its wheel."""

from importlib.resources import files
import hashlib
import json
from pathlib import Path
import subprocess

from .assets import ASSETS, source_path

def tools_identity():
    embedded = files("lurker_lab").joinpath("_build.json")
    if embedded.is_file():
        identity = json.loads(embedded.read_text())
        if identity.get("schema") != 1 or not identity.get("files"):
            raise ValueError("installed tool package lacks its source file inventory")
        for name, expected in identity["files"].items():
            path = Path(name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("invalid tool source inventory path")
            actual = hashlib.sha256(files("lurker_lab").joinpath(name).read_bytes()).hexdigest()
            if actual != expected:
                raise ValueError(f"installed tool source changed: {name}")
        return identity
    package = Path(__file__).resolve().parents[1]
    try:
        root = subprocess.check_output(["git", "-C", str(package), "rev-parse", "--show-toplevel"], text=True).strip()
        relative = str(package.parents[1].relative_to(root))
        dirty = subprocess.check_output(["git", "-C", root, "status", "--porcelain", "--", relative, *ASSETS.values()], text=True)
        if dirty:
            raise ValueError("commit the tool sources before dispatch")
        commit = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
        tree = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD^{tree}"], text=True).strip()
        names = subprocess.check_output(["git", "-C", root, "ls-files", "-z", "--", str(package.relative_to(root))])
        sources = {}
        for name in names.decode().split("\0"):
            if name:
                source = Path(root) / name
                sources[str(source.relative_to(package))] = hashlib.sha256(source.read_bytes()).hexdigest()
        for name in ASSETS:
            if name in sources:
                raise ValueError("canonical report assets must not have tracked package copies")
            sources[name] = hashlib.sha256(source_path(package, name).read_bytes()).hexdigest()
        return {"schema": 1, "commit": commit, "tree": tree, "files": sources}
    except subprocess.CalledProcessError as error:
        raise ValueError("installed tool package has no build revision record") from error
