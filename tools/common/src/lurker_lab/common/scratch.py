"""Private scratch space for lab jobs. Never use an installed app directory."""

import os
from pathlib import Path
import stat
import sys

from .source import private_directory


BASE = Path("/opt/srv/build/lurker" if sys.platform == "darwin" else "/srv/build/lurker")


def scratch_root():
    """Use the job TMPDIR, or the workspace default for a direct invocation."""
    if os.geteuid() == 0:
        protected = BASE / "protected"
        for ancestor in (*reversed(protected.parents), protected):
            entry = ancestor.lstat()
            if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != 0 or entry.st_mode & 0o022:
                raise ValueError("Unsafe protected scratch parent")
        return private_directory(protected / "tmp")
    selected = os.environ.get("TMPDIR")
    path = Path(selected) if selected else BASE / "workspace/tmp"
    if path in {Path("/tmp"), Path("/var/tmp"), Path("/private/tmp")} or (
            sys.platform == "darwin" and path.resolve().is_relative_to("/private/var/folders")):
        path = BASE / "workspace/tmp"
    if not path.is_absolute() or ".." in path.parts or path.is_symlink():
        raise ValueError("Unsafe temporary directory")
    return private_directory(path).resolve(strict=True)
