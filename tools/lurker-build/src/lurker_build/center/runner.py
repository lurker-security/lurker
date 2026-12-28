"""Hand the exclusive collector lock to an independent coordinator process."""

import os
import subprocess
import sys
import threading
from pathlib import Path

from ..common.inventory import load_site
from ..common.transport.collection_lock import collection_lock
from ..engine.cli import execute

BOOTSTRAP = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurker_build.center.runner import main
raise SystemExit(main())
"""


def launch(root, config, command):
    """The child inherits the locked open file description, never the client's terminal."""
    with collection_lock(root) as lock:
        descriptor = os.open(
            root / "runner.log", os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(descriptor, "ab") as log:
            child = subprocess.Popen(
                [
                    sys.executable,
                    "-ISB",
                    "-c",
                    BOOTSTRAP,
                    str(Path(__file__).resolve().parents[2]),
                    str(root),
                    str(config),
                    command,
                    str(lock),
                ],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                pass_fds=(lock,),
                start_new_session=True,
            )
    # Web and terminal clients can outlive any number of detached builds.
    threading.Thread(target=child.wait, daemon=True, name=f"wait-{root.name}").start()


def main():
    _, directory, config, command, descriptor = sys.argv
    root, lock = Path(directory), int(descriptor)
    os.set_inheritable(lock, False)
    if not os.path.samestat(os.fstat(lock), (root / ".collector.lock").lstat()):
        raise ValueError("Build collector lock changed")
    site = load_site(Path(config))
    if site.roots["build_root"] / root.name != root:
        raise ValueError("Build root changed")
    return execute(root, site, command)
