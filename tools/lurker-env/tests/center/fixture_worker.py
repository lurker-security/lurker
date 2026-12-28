"""An unprivileged local stand-in for the native OS work, running the actual worker ZIP."""

import signal
import sys
import time
from pathlib import Path


def main():
    archive, request_path, root = map(Path, sys.argv[-3:])
    sys.path.insert(0, str(archive))
    from lurker_env.common.control import Aborted, Gate
    from lurker_env.common.records import atomic_json, read_json, sha256_file
    from lurker_env.common.transport.jobs import start_worker

    signal.alarm(75)
    start_worker(root)
    request = read_json(request_path)
    assert request["managed"]
    assert request["source"]["sha256"] == sha256_file(request["bundle_path"])
    print("Fixture checking " + request["host"]["id"], flush=True)
    gate = Gate(root)
    atomic_json(root / "progress.json", {"detail": "Checking disposable fixture", "current": 2, "total": 4})
    try:
        while not Path(__file__).with_name("complete").exists():
            gate.checkpoint()
            time.sleep(0.1)
        gate.checkpoint()
        result = {"status": "ready", "lock_retained": False}
    except Aborted as error:
        result = {"status": "aborted", "lock_retained": False, "reason": str(error)}
    atomic_json(root / "terminal.json", result)


if __name__ == "__main__":
    main()
