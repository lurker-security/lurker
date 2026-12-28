"""Operator requests for one assignment, acknowledged by its owning worker."""

import os
import signal
import time
from pathlib import Path

from .records import atomic_json, bounded_regular_file, load_json
from .validation import fields, integer

REQUEST = "operator.json"
ACK = "operator-ack.json"


def validate(request):
    fields(request, "sequence action")
    integer(request["sequence"], 1)
    if request["action"] not in ("pause", "resume", "abort"):
        raise ValueError("Invalid job action")
    return request


def read(folder, name=REQUEST):
    try:
        return validate(load_json(bounded_regular_file(Path(folder) / name, 1024)))
    except FileNotFoundError:
        return None


def deliver(folder, request):
    """Retries may repeat a delivery but may never undo an abort or a newer intent."""
    validate(request)
    previous = read(folder)
    if previous == request:
        return
    if previous and (previous["action"] == "abort" or request["sequence"] <= previous["sequence"]):
        raise ValueError("Stale job control request")
    atomic_json(Path(folder) / REQUEST, request)


class Control:
    """Only the parent of a live, unreaped process may signal its new session."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.stopped = None

    def update(self, child=None, *, delegate_pause=False):
        request = read(self.folder)
        if not request:
            return None
        action = request["action"]
        if delegate_pause or action == "abort":
            return action
        pause = action == "pause"
        if child is not None and pause != (self.stopped is child):
            if child.returncode is not None or os.getpgid(child.pid) != child.pid:
                raise ValueError("Build command no longer owns its process group")
            os.killpg(child.pid, signal.SIGSTOP if pause else signal.SIGCONT)
        self.stopped = child if pause else None
        if request != read(self.folder, ACK):
            atomic_json(self.folder / ACK, request)
        return action

    def checkpoint(self, remaining):
        """Wait between commands without changing the original worker deadline."""
        while (action := self.update()) == "pause":
            time.sleep(min(0.25, remaining()))
        return action

    def before_command(self, deadline):
        """Keep nested build scripts from starting a new compiler during a pause."""

        def remaining():
            seconds = deadline - time.monotonic()
            if seconds <= 0:
                raise TimeoutError("Build command deadline expired while paused")
            return seconds

        if self.checkpoint(remaining) == "abort":
            raise KeyboardInterrupt  # Follow the native wrapper's normal cancellation path.
        remaining()
