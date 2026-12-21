"""Verify a completed V05 CLI close without another product command."""

from hashlib import sha256
import json

from lurker_lab.common.records import atomic_json
from ..packages.retained_host import run
from .netbsd_storage_fixture import administrator_netbsd_fixture_source


def pending_close(target, case, work, evidence):
    def saved(label):
        return evidence("V05", label)

    opened = saved("storage-fixture-7-observe-open-verify-observation")
    claim, state = opened["claim"], opened["state"]
    transaction = sha256((target.sha + "/" + case["key"]).encode()).hexdigest()[:32]
    close = saved("close-verify-terminal")
    observation = saved("storage-fixture-8-observe-close-verify-command")
    resource = dict(kind="installed-storage-fixture", transaction=transaction, operation=str(work), reason="protocol")
    if (case["key"] != "netbsd/V05/cgd/ufs2/inner/file/mixed/cli/passphrase/aes/default"
            or case["steps"][-1]["id"] != "close-verify-native-resources-released"
            or case["steps"][-1]["status"] != "FAIL" or any(s["status"] != "PASS" for s in case["steps"][:-1])
            or saved("retained-resources")["resources"] != [resource] or not saved("storage-before")["valid"]
            or claim["transaction"] != transaction or claim["lock"] != target.owner or not claim["source"]
            or state["status"] != "open" or state["sequence"] != 7 or state["next_phase"] != 2
            or state["pending_action"] is not None or not state["current_chain"]
            or close["argv"] != [target.identity.sudo, "-n", "--", "/usr/pkg/bin/lurker", "unmount", claim["mountpoint"]]
            or close["status"] != "completed" or close["retained"] or close["exit"] != 0
            or observation["status"] != "completed" or observation["retained"] or observation["exit"] != 1):
        raise ValueError("The original NetBSD close did not complete before the failed observation.")
    return opened | {"state": state | dict(sequence=8, pending_action="observe-close-verify")}


def release_closed(target, python, expected):
    claim = expected["claim"]
    packet = dict(schema=1, transaction=claim["transaction"], lock=target.owner)

    def step(action, recheck=None):
        program = administrator_netbsd_fixture_source(recheck=recheck)
        result = run(target, python, program, packet | dict(action=action), admin=True, timeout=180)
        if result.get("claim") != claim:
            raise ValueError("The NetBSD file fixture changed.")
        return result["state"]

    state = step("inspect")
    if state == expected["state"]:
        recheck = sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest()
        state = step("observe-close-verify", recheck)
    if (state["status"] not in {"closed", "retired"} or state["next_phase"] != 3 or state["current_chain"]
            or state["pending_action"] is not None or state["sequence"] != (9 if state["status"] == "closed" else 10)):
        raise ValueError("The original NetBSD close is unresolved.")
    if state["status"] == "closed":
        state = step("retire")
    if state["status"] != "retired" or any(state["release"][k] for k in ("kernel_cgd", "kernel_vnodes", "process_references")):
        raise ValueError("The original NetBSD file still has native references.")
    atomic_json(target.output / "retired-cgd.json", target.binding | dict(release=state["release"]))
