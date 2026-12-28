"""Cooperative stops between operations, including inside an isolated native worker."""

import fcntl
import os
import time
from pathlib import Path

from .records import atomic_json, read_json


class Aborted(Exception):
    """A safe boundary was reached after an explicit abort request."""


def owns_lease(directory):
    """An active coordinator holds an exclusive lock across exec and dispatch."""
    try:
        with (directory / "lease").open("r+b") as lease:
            try:
                fcntl.flock(lease, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
    except FileNotFoundError:
        pass
    return False


class Gate:
    """The coordinator requests a state. Only the executing process can acknowledge it."""

    def __init__(self, directory):
        self.root = Path(directory)
        self.request = self.root / "control.json"
        self.receipt = self.root / "control-ack.json"

    def intent(self):
        return read_json(self.request) if self.request.exists() else {"sequence": 0, "action": "run"}

    def acknowledged(self):
        return read_json(self.receipt) if self.receipt.exists() else None

    def send(self, action, sequence):
        if action not in ("run", "pause", "abort") or type(sequence) is not int or sequence < 0:
            raise ValueError("Invalid job control")
        # A delayed SSH delivery must never reinstate an earlier pause or override an abort.
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            previous = self.intent()
            if sequence > previous["sequence"] and previous["action"] != "abort":
                atomic_json(self.request, {"sequence": sequence, "action": action})
        finally:
            os.close(fd)

    def acknowledge(self, intent):
        if intent and intent == self.intent() and intent != self.acknowledged():
            atomic_json(self.receipt, intent)

    def checkpoint(self, *, require_coordinator=False):
        while True:
            # A local playbook cannot be reattached after its coordinator dies.
            # Native remote workers can be observed again and retain their gate.
            if require_coordinator and not owns_lease(self.root):
                raise Aborted("Env coordinator lost. Stopped before starting another Ansible task.")
            intent = self.intent()
            if intent["sequence"]:
                self.acknowledge(intent)
            if intent["action"] == "run":
                return
            if intent["action"] == "abort":
                raise Aborted("Stopped at a safe checkpoint. Completed changes are preserved.")
            time.sleep(0.2)
