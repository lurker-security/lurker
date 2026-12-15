"""Publish readiness once. Only an external administrator can cut power."""

import time

from lurker_lab.common.lock import HostLock
from lurker_lab.common.transport.polling import poll
from lurker_lab.common.records import atomic_json, bounded_regular_file, load_json, read_json
from lurker_lab.common.transport.ssh import Identity, identify
from lurker_lab.common.transport.guest_reboot import owner_record, same_machine
from lurker_lab.suites.planning.permissions import require_power_target
from .power_event import power_ticket, verify_cut


def observe_power_cut(transport, host, request, checkpoint, local):
    require_power_target(host)
    before = Identity(**checkpoint["before"])
    ticket = power_ticket(checkpoint)
    if (ticket["host"] != host.id or ticket["round"] != request["round"]
            or before.record() != request["identity"]):
        raise ValueError("power-loss checkpoint differs from the assigned host or round")
    lock = HostLock(transport, before, request["token"], request["round"])
    owner = owner_record(before, request["token"], request["round"])
    ready, event = local / "power-ready.json", local / "power-event.json"
    if ready.exists():
        if read_json(ready) != ticket:
            raise ValueError("original power-loss ticket changed")
    else:
        if event.exists() or identify(transport) != before or lock.inspect() != owner:
            raise ValueError("power-loss workload lost its original boot or lock")
        if time.time_ns() >= ticket["expires_ns"]:
            return {"status": "BLOCKED", "reason": "power-loss readiness expired"}
        atomic_json(ready, ticket)

    def observe():
        current = identify(transport)
        if (not same_machine(before, current) or current.release != before.release
                or lock.inspect() != owner):
            raise ValueError("power-loss target, kernel or ownership changed")
        if current.boot == before.boot:
            return time.time_ns() >= ticket["expires_ns"] + 60 * 10**9, {
                "status": "BLOCKED", "reason": "no external power event observed"}
        boot = {"after": current.record()}
        if not event.exists():
            return True, {"status": "BLOCKED", "boot": boot, "reason": "new boot without external evidence"}
        record = load_json(bounded_regular_file(event, 4096))
        verify_cut(checkpoint, record, before, current)
        return True, {"status": "PASS", "boot": boot, "event": record}

    remaining = max(0, (ticket["expires_ns"] - time.time_ns()) / 10**9)
    return poll(observe, time.monotonic() + remaining + 600, now=time.monotonic, sleep=time.sleep)
