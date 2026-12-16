"""Run fixed capability probes without retaining credential or key output."""

import hashlib
from pathlib import Path
import subprocess
import time


class ProbeCommands:
    def __init__(self, directory, environment):
        self.directory = Path(directory)
        self.environment = environment
        self.records = []

    def run(self, name, argv, *, private_input=None):
        arguments = list(map(str, argv))
        record = {"id": name, "argv": [value.replace(str(self.directory), "<fixture>") for value in arguments]}
        started = time.monotonic()
        options = {"input": private_input} if private_input is not None else {"stdin": subprocess.DEVNULL}
        try:
            result = subprocess.run(arguments, cwd=self.directory, env=self.environment, umask=0o077,
                                    capture_output=True, timeout=30, **options)
            record["exit"] = result.returncode
            for stream in ("stdout", "stderr"):
                data = getattr(result, stream)
                record[stream] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        except subprocess.TimeoutExpired:
            record.update(exit=None, reason="timeout")
            result = None
        except OSError as error:
            record.update(exit=None, reason="unavailable", errno=error.errno)
            result = None
        record["duration_ms"] = int((time.monotonic() - started) * 1000)
        self.records.append(record)
        return result

    def succeeds(self, name, argv, *, private_input=None):
        result = self.run(name, argv, private_input=private_input)
        return result is not None and result.returncode == 0
