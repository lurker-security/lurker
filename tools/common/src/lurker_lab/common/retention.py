"""Expire collected operations by ID on the assigned machines."""

from concurrent.futures import ThreadPoolExecutor
from inspect import getsource
import json
from pathlib import Path
import re
import sys

from .interpreter import resolve
from .transport.ssh import SSH, identify


def archives(parent, kind):
    """IDs start with UTC creation time. Recollection does not change their order."""
    parent = Path(parent)
    if parent.is_symlink() or not parent.is_dir():
        return []
    pattern = re.compile(kind + r"-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}")
    return sorted(p for p in parent.iterdir()
                  if pattern.fullmatch(p.name) and not p.is_symlink() and p.is_dir())


def remove_tree(root):
    """Also sent to workers. Keep links and mounts out of managed paths."""
    import os
    from pathlib import Path
    import shutil
    import stat

    root = Path(root)
    if not os.path.lexists(root):
        return
    # A site can live below a system alias such as /srv on macOS. Resolve
    # only its ancestors. The site, managed parent and operation must be real.
    if root.is_absolute() and ".." not in root.parts and len(root.parents) >= 3:
        base = root.parents[2]
        root = base.resolve(strict=True) / root.relative_to(base)
    # Expiration owns individual operations. It must never clear the lab,
    # its login workspace or the administrator records.
    for base in (root, *root.parents):
        if base.parts[-3:] == ("srv", "build", "lurker"):
            relative = root.relative_to(base)
            if relative.parts in ((), ("workspace",)) or relative.parts[:1] == ("protected",):
                raise ValueError(f"refusing full lab cleanup at {root}")
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or root.resolve() != root or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or not shutil.rmtree.avoids_symlink_attacks):
        raise ValueError(f"unsafe operation directory {root}")

    def fail(error):
        raise error

    for path, _, _ in os.walk(root, onerror=fail):
        if os.path.ismount(path):
            raise ValueError(f"mounted directory in {root}")
    shutil.rmtree(root)


def on_worker(host, machine, action, *args):
    """Run a self-contained cleanup function as the original login on the expected host."""
    transport = SSH(host)
    identity = identify(transport)
    if identity.machine != machine:
        raise ValueError(f"{host.id} machine changed")
    roots = host.resolved_roots(identity.home)
    python = resolve(transport)["python"]
    if not python:
        raise ValueError(f"{host.id} Python unavailable")
    code = ("import json, sys\nfrom pathlib import Path\n" + getsource(remove_tree) + "\n" +
            getsource(action) + "\n" + action.__name__ + "(*json.loads(sys.argv[1]))")
    transport.python(python, code, [json.dumps([roots, host.id, *args])], timeout=90)


def expire(site, jobs):
    """Keep coordinator records for another attempt if any worker is unavailable."""
    with ThreadPoolExecutor(max_workers=site.parallel_hosts) as pool:
        pending = [pool.submit(on_worker, site.hosts[name], *args) for name, args in jobs.items()]
        for task in pending:
            task.result()


def attempt(cleanup, *args):
    # Cleanup failures must not replace an already published product verdict.
    try:
        cleanup(*args)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        print(f"Cleanup deferred: {error}", file=sys.stderr)


def discard_scratch(transport, python, paths, timeout=60):
    """Remove only operation-specific scratch after transfer over the verified connection."""
    code = "import sys\n" + getsource(remove_tree) + "\nfor path in sys.argv[1:]: remove_tree(path)"
    transport.python(python, code, [str(path) for path in paths], timeout=timeout)
