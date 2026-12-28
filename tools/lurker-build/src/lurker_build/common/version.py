"""Pin the Build worker to its committed source revision."""

import hashlib
import json
import zipfile
from importlib.resources import files
from io import BytesIO
from pathlib import Path

from .source import coordinator_git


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
        root = coordinator_git(package, "rev-parse", "--show-toplevel").decode().strip()
        relative = package.relative_to(root)
        paths = [str(relative / name) for name in ("__init__.py", "common", "engine")]

        def git(*args):
            return coordinator_git(root, *args)

        if git("status", "--porcelain", "--", *paths):
            raise ValueError("commit the Build worker sources before dispatch")
        commit = git("rev-parse", "HEAD").decode().strip()
        tree = git("rev-parse", commit + "^{tree}").decode().strip()
        # Derive expected bytes from the named tree, never a second view of
        # the mutable checkout. package_tools checks each file as it is packed.
        data = git("archive", "--format=zip", commit, "--", *paths)
        with zipfile.ZipFile(BytesIO(data)) as archive:
            sources = {
                Path(entry.filename).relative_to(relative).as_posix(): hashlib.sha256(
                    archive.read(entry)
                ).hexdigest()
                for entry in archive.infolist()
                if not entry.is_dir()
            }
        return {"schema": 1, "commit": commit, "tree": tree, "files": sources}
    except (ValueError, zipfile.BadZipFile) as error:
        raise ValueError(f"Cannot identify the Build worker. {error}") from error
