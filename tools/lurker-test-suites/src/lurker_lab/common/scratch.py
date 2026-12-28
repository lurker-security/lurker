"""Private scratch space for lab jobs. Never use an installed app directory."""

import os
from pathlib import Path
import stat
import sys

from .source import private_directory


BASE = Path("/opt/srv/build/lurker" if sys.platform == "darwin" else "/srv/build/lurker")


def qa_workspace():
    """Short paths for native test mounts. Reboot checks use the same root."""
    if not os.getuid() or os.getuid() != os.geteuid():
        raise ValueError("Test mounts require the login user")
    work = BASE / "workspace"
    if work.resolve(strict=True) != work:
        raise ValueError("The test workspace is not canonical")
    return private_directory(private_directory(work) / "test")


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


NETBSD_PRIVATE_TMP = r'''umask 077
for path in /srv /srv/build /srv/build/lurker /srv/build/lurker/protected; do
    test ! -L "$path"
    test "$(/usr/bin/find "$path" -prune -type d -user root -group wheel ! -perm -0020 ! -perm -0002 -print)" = "$path"
done
scratch=/srv/build/lurker/protected/tmp
test -d "$scratch" || /bin/mkdir -m 700 "$scratch"
test ! -L "$scratch"
test "$(/usr/bin/find "$scratch" -prune -type d -user root -group wheel -perm 0700 -print)" = "$scratch"
'''
