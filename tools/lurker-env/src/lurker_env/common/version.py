"""Freeze just the Env worker package, never operator files or client dependencies."""

import hashlib
from importlib.resources import files
import json
from pathlib import Path
import subprocess

from .records import sha256_file


def worker_files(package):
    """Enumerate sources for local tests without requiring a clean Git checkout."""
    return {path.relative_to(package).as_posix(): sha256_file(path)
            for path in package.rglob("*") if path.is_file() and path.suffix in (".py", ".json")}


def worker_tools(identity, component):
    if component != "environment":
        raise ValueError("unknown worker component")
    return identity | {"files": {path: digest for path, digest in identity["files"].items()
                                 if path == "__init__.py" or path.startswith(("environment/", "common/"))}}


def tools_identity(owner="environment"):
    if owner != "environment":
        raise ValueError("unknown development tool")
    package = files("lurker_env")
    embedded = package.joinpath("_build.json")
    if embedded.is_file():
        identity = json.loads(embedded.read_text())
        if identity.get("schema") != 1 or not identity.get("files"):
            raise ValueError("worker has no source file inventory")
        for name, expected in identity["files"].items():
            if Path(name).is_absolute() or ".." in Path(name).parts:
                raise ValueError("invalid tool source inventory path")
            if hashlib.sha256(package.joinpath(name).read_bytes()).hexdigest() != expected:
                raise ValueError(f"worker source changed: {name}")
        return identity

    root = Path(__file__).resolve().parents[1]
    git = ["git", "-C", str(root)]
    try:
        if subprocess.check_output([*git, "status", "--porcelain", "--", "."]):
            raise ValueError("commit the tool sources before dispatch")
        commit, tree = subprocess.check_output([*git, "rev-parse", "HEAD", "HEAD^{tree}"], text=True).splitlines()
        paths = subprocess.check_output([*git, "ls-files", "-z", "--", "."]).decode().split("\0")
    except subprocess.CalledProcessError as error:
        raise ValueError("run Lurker Env from a committed checkout") from error
    return {"schema": 1, "commit": commit, "tree": tree,
            "files": {path: sha256_file(root / path) for path in paths if path}}
