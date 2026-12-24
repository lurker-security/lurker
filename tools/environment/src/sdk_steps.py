"""Journal login-user build commands and their executable identities."""

import os
from pathlib import Path
import subprocess

from lurker_lab.common.records import atomic_json, sha256_file


def command(name, argv, environment, journal, *, source=None, executable=None):
    path = Path(journal)
    record = {"id": name, "owner": os.getuid(), "argv": list(map(str, argv)), "status": "started"}
    if source is not None:
        record["source"] = source
    if executable is not None:
        record["executable"] = str(executable)
    atomic_json(path / (name + ".json"), record)
    atomic_json(path / "progress.json", {"detail": "Setup · " + name.replace("-", " "),
                                        "step": name.replace("-", " ")})
    try:
        with (path / (name + ".log")).open("wb") as output:
            result = subprocess.run(argv, executable=executable, env=environment,
                                    stdout=output, stderr=subprocess.STDOUT, timeout=7200)
        record.update(exit=result.returncode, log_sha256=sha256_file(path / (name + ".log")),
                      status="ready" if result.returncode == 0 else "failed")
        atomic_json(path / (name + ".json"), record)
        if result.returncode:
            raise RuntimeError(f"{name} failed with exit {result.returncode}, see its native operation log")
    except (OSError, subprocess.TimeoutExpired) as error:
        record.update(status="failed", error=str(error))
        atomic_json(path / (name + ".json"), record)
        raise
    return record
