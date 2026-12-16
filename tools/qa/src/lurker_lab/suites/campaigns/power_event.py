"""Evidence exchanged with an independently operated power controller."""

import hashlib
import re

from lurker_lab.common.records import json_bytes
from lurker_lab.common.transport.guest_reboot import same_machine


def power_ticket(checkpoint):
    ready = checkpoint["request"]["ready"]
    pid = checkpoint["request"]["pid"]
    if type(pid) is not int or pid <= 1:
        raise ValueError("expected a live workload process identifier")
    if (ready["status"] != "ready-for-abrupt-poweroff" or ready["run"] != checkpoint["request"]["round"]
            or not re.fullmatch("[a-f0-9]{64}", ready["sha256"])
            or ready["durable"] != ["file-fsync", "rename-directory-fsync", "sqlite-FULL-WAL-commit"]
            or ready["sqlite_connection_open"] is not True or ready["global_sync"] is not False
            or ready["clean_unmount"] is not False or type(ready["created_ns"]) is not int):
        raise ValueError("invalid power-loss workload acknowledgement")
    before = checkpoint["before"]
    return {"schema": 1, "round": ready["run"], "host": before["host_id"], "machine": before["machine"],
            "pid": pid, "boot": before["boot"], "case": checkpoint["case_key"], "payload_sha256": ready["sha256"],
            "checkpoint_sha256": hashlib.sha256(json_bytes(checkpoint)).hexdigest(),
            "expires_ns": ready["created_ns"] + 900 * 10**9}


def verify_cut(checkpoint, event, before, after):
    ticket = power_ticket(checkpoint)
    # Only the external controller can attest to the cause of a boot change.
    if (before.record() != checkpoint["before"] or not same_machine(before, after)
            or before.release != after.release or before.boot == after.boot):
        raise ValueError("power loss requires the same machine and kernel on a new boot")
    if (not isinstance(event, dict) or set(event) != {"ticket_sha256", "event", "cut_ns", "workload_alive"}
            or event["ticket_sha256"] != hashlib.sha256(json_bytes(ticket)).hexdigest()
            or event["event"] != "abrupt-power-off" or event["workload_alive"] is not True
            or type(event["cut_ns"]) is not int
            or not checkpoint["request"]["ready"]["created_ns"] < event["cut_ns"] < ticket["expires_ns"]):
        raise ValueError("external power cut was not confirmed for this workload")
