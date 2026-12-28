"""Pin the Build worker to its committed source revision."""

from importlib.resources import files
import hashlib
import json
from pathlib import Path
import subprocess


def tools_identity():
    """Verify an embedded worker archive or inventory its checkout sources."""
    embedded = files("lurker_build").joinpath("_build.json")
    if embedded.is_file():
        identity = json.loads(embedded.read_text())
        if identity.get("schema") != 1 or not identity.get("files"):
            raise ValueError("installed tool package lacks its source file inventory")
        for name, expected in identity["files"].items():
            path = Path(name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("invalid tool source inventory path")
            actual = hashlib.sha256(files("lurker_build").joinpath(name).read_bytes()).hexdigest()
            if actual != expected:
                raise ValueError(f"installed tool source changed: {name}")
        return identity
    package = Path(__file__).resolve().parents[1]
    try:
        root = subprocess.check_output(["git", "-C", str(package), "rev-parse", "--show-toplevel"], text=True).strip()
        relative = package.relative_to(root)
        paths = [str(relative / name) for name in ("__init__.py", "common", "engine")]

        def git(*args):
            return subprocess.check_output(["git", "--no-optional-locks", "-C", root, *args])

        if git("status", "--porcelain", "--", *paths):
            raise ValueError("commit the Build worker sources before dispatch")
        commit = git("rev-parse", "HEAD").decode().strip()
        tree = git("rev-parse", commit + "^{tree}").decode().strip()
        sources = {}
        for name in git("ls-files", "-z", "--", *paths).decode().split("\0"):
            if name:
                source = Path(root) / name
                sources[source.relative_to(package).as_posix()] = hashlib.sha256(source.read_bytes()).hexdigest()
        return {"schema": 1, "commit": commit, "tree": tree, "files": sources}
    except subprocess.CalledProcessError as error:
        raise ValueError("installed tool package has no build revision record") from error
