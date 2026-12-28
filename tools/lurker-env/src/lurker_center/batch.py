"""Reuse work only among detached coordinators of a single submission."""

import fcntl
import os
import time
from contextlib import contextmanager
from dataclasses import asdict

from lurker_env.common import console
from lurker_env.common.records import atomic_json, read_json
from lurker_env.common.source import private_directory
from lurker_env.common.transport.ssh import Identity, probe_machine

FRESH_SECONDS = 30


@contextmanager
def exclusive(directory):
    """Wait cooperatively and release the lock even if the producer exits."""
    directory = private_directory(directory)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        while True:
            console.checkpoint()
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.1)
        yield directory
    finally:
        os.close(fd)


class RunInputs:
    def __init__(self, root, revision):
        self.root = root
        self.revision = revision

    def probe(self, host, transport_factory):
        # An alias can be shared for duplicate detection even if its platform
        # check failed. Never cache the raw machine ID or SSH host key.
        with exclusive(self.root / "checks" / self.revision / host.id) as directory:
            path = directory / "identity.json"
            if path.exists():
                data = read_json(path)
                if 0 <= time.time() - data["time"] < FRESH_SECONDS:
                    identity = Identity(**data["identity"]) if data["identity"] else None
                    return identity, data["machine"], data["error"]
            identity, machine, error = probe_machine(host, transport_factory)
            atomic_json(
                path,
                {
                    "time": time.time(),
                    "identity": asdict(identity) if identity else None,
                    "machine": machine,
                    "error": error,
                },
            )
            return identity, machine, error
