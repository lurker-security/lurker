"""Retire verified Build scratch after collection. Keep archives and the worker journal."""

from pathlib import Path

from lurker_build.common.packages import SUFFIX


RETIRE = r"""
import hashlib, os, shutil, stat, sys
from pathlib import Path

parent, operation, device, inode, commit, copy, digest = sys.argv[1:]
if not operation.startswith("build-") or Path(operation).name != operation:
    raise ValueError("invalid checkout name")
parent_fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
try:
    try:
        info = os.stat(operation, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        info = None
    if info:
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
                or (info.st_dev, info.st_ino) != (int(device), int(inode))
                or not shutil.rmtree.avoids_symlink_attacks
                or (Path(parent) / operation / ".git/HEAD").read_text().strip() != commit):
            raise ValueError("build checkout identity changed")
        shutil.rmtree(operation, dir_fd=parent_fd)
finally:
    os.close(parent_fd)
if copy:
    path = Path(copy)
    if path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ValueError("unexpected package scratch file")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("scratch package differs from collected bytes")
        path.unlink()
"""


def retire(transport, request, job, source_root, result, timeout):
    name = result["host"]
    package = result["package"]
    copy = ""
    if name != "macos":
        prefix = "lurker-" + request["version"] if SUFFIX[name] in (".pkg", ".tgz") else "candidate"
        copy = str(Path(job) / "work/b05" / (prefix + SUFFIX[name]))
    transport.python(request["python"], RETIRE,
                     [str(source_root), request["operation"], *map(str, result["checkout_identity"]),
                      request["product"]["commit"], copy, package["sha256"]], timeout=timeout)
