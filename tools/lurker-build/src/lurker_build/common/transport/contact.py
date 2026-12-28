"""Inspect the complete target selection before independent SSH recovery."""

from threading import Lock
import time

from lurker_build.common.commands import utc_now
from .polling import poll
from .ssh import IDENTITY_PROBE, RemoteCommandError, RemoteError, inspect_hosts
from lurker_build.common.validation import timestamp


def contacts(pool, hosts, deadline, transport):
    """Return ready targets first and a resolver for each original assignment."""
    end = time.monotonic() + (timestamp(deadline) - utc_now()).total_seconds()
    lock = Lock()
    from lurker_build.common import console
    output = console.active()
    checked = set()
    if output:
        output.stage("Check hosts", 0, len(hosts))

    def probe(name, cutoff=None):
        try:
            if output:
                output.progress(name, "Checking SSH, sudo and machine identity", status="CHECKING")
            connection = transport(hosts[name])
            if cutoff is not None:
                connection.deadline = cutoff
            response = connection.shell(IDENTITY_PROBE)
        except RemoteError as error:
            response = error
        if output:
            with lock:
                if name not in checked:
                    checked.add(name)
                    output.checked(name, "SSH check failed" if isinstance(response, RemoteError) else "SSH and sudo ready")
        return response

    replies = dict(zip(hosts, pool.map(probe, hosts), strict=True))

    class Recorded:
        def __init__(self, host):
            self.reply = replies[host.id]

        def shell(self, script):
            if isinstance(self.reply, RemoteError):
                raise self.reply
            return self.reply

    identities, problems = inspect_hosts(hosts.values(), Recorded)
    pending = {name for name, reply in replies.items()
               if isinstance(reply, RemoteError) and not isinstance(reply, RemoteCommandError)}

    def resolve(name, *, wait=True, until=None, cancelled=None):
        if name not in pending:
            return identities.get(name), problems.get(name)
        if not wait:
            raise replies[name]
        first = [replies[name]]

        def retry():
            if cancelled and cancelled():
                return True, replies[name]
            response = first.pop() if first else probe(name, cutoff if until else None)
            if isinstance(response, RemoteError) and not isinstance(response, RemoteCommandError):
                if output:
                    output.progress(name, "SSH unavailable. Waiting to retry.", status="CHECKING")
                raise response
            return True, response

        cutoff = end if until is None else time.monotonic() + (timestamp(until) - utc_now()).total_seconds()
        recovered = poll(retry, cutoff, now=time.monotonic, sleep=time.sleep, changed=cancelled)
        with lock:
            replies[name] = recovered
            valid, errors = inspect_hosts(hosts.values(), Recorded)
            return valid.get(name), errors.get(name)

    return sorted(hosts, key=pending.__contains__), resolve
