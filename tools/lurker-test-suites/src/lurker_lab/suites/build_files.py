"""Stage explicitly selected packages separately from shared round inputs."""

import hashlib
import os
import stat
from contextlib import contextmanager
from pathlib import Path

from lurker_lab.common.packages import SUFFIX, target
from lurker_lab.common.records import sync_directory
from lurker_lab.common.source import RECEIVE, private_directory


def check_name(host, name):
    """Use a single basename on both systems. Native inspection still determines compatibility."""
    suffix = SUFFIX[host]
    if (
        not isinstance(name, str)
        or not name.isprintable()
        or "/" in name
        or "\\" in name
        or not name.endswith(suffix)
        or len(name) <= len(suffix)
        or len(name.encode("utf-8")) > 255
    ):
        raise ValueError(f"{host} requires a package filename ending in {suffix}.")


def check_file(host, path):
    path = Path(path)
    check_name(host, path.name)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size <= 0:
        raise ValueError(f"{host} requires a nonempty, regular package file without links.")
    return info


def stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def open_package(host, path):
    """Check the same open file before and after a streaming copy."""
    before = check_file(host, path)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:

        def unchanged():
            if stamp(before) != stamp(os.fstat(fd)) or stamp(before) != stamp(check_file(host, path)):
                raise ValueError(f"The build file for {host} changed during transfer.")

        unchanged()
        yield stream, before.st_size
        unchanged()


def snapshot(host, path, directory):
    """Only the native reader may supply version and revision for a loose package."""
    path = Path(path)
    with open_package(host, path) as (source, size):
        parent = private_directory(directory / host)
        destination = parent / path.name
        digest = hashlib.sha256()
        with open(destination, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as output:
            remaining = size
            while remaining:
                block = source.read(min(1024 * 1024, remaining))
                if not block:
                    raise ValueError(f"The build file for {host} changed during transfer.")
                digest.update(block)
                output.write(block)
                remaining -= len(block)
            output.flush()
            os.fsync(output.fileno())
        sync_directory(parent)
    return target(host) | {
        "path": f"{host}/{path.name}",
        "bytes": size,
        "sha256": digest.hexdigest(),
        "version": None,
        "product_commit": None,
    }


def transfer_package(transport, interpreter, root, remote_root, record):
    """Stream just this host's snapshot through the normal digest-checking SSH receiver."""
    host = transport.host.id
    name = Path(record["path"]).name
    check_name(host, name)
    if record["path"] != f"{host}/{name}":
        raise ValueError("Build file belongs to another target.")
    source = private_directory(root / "manual")
    path = private_directory(source / host) / name
    destination = remote_root / host
    with open_package(host, path) as (stream, size):
        if size != record["bytes"] or hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
            raise ValueError(f"Saved build file for {host} changed.")
        stream.seek(0)
        response = transport.python(
            interpreter, RECEIVE, [str(destination), name, record["sha256"]], stdin=stream, timeout=300
        )
    if response.stdout.decode().rstrip("\n") != str(destination / name):
        raise ValueError("Native build file transfer returned an unexpected path.")
