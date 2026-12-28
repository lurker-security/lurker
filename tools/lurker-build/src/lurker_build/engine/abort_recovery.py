"""Recheck an aborted Mac compiler without signalling processes or changing its receipt."""

import hashlib
from inspect import getsource
import json

from lurker_build.common.records import json_bytes, read_json


def recoverable(item):
    retained = item.get("retained", [])
    return (item.get("host") == "macos" and item["status"] == "ERROR" and item.get("lock_retained")
            and item.get("package") is None
            and [(s["stage"], s["status"]) for s in item["stages"]] == [("B04", "ABORTED")]
            and [r["kind"] for r in retained] == ["process", "macos-artifact-ownership", "workspace"]
            and retained[0]["operation"] == "native-build-exit" and retained[2]["stage"] == "B04")


def resolved(item, proof):
    cleanup = proof["cleanup"]
    if (not recoverable(item) or proof["terminal_sha256"] != hashlib.sha256(json_bytes(item)).hexdigest()
            or set(cleanup) != {"target", "temporary"} or not all(c["clean"] is True for c in cleanup.values())):
        raise ValueError("unverified Build abort cleanup")
    return item | dict(status="ABORTED", retained=[], lock_retained=False, cleanup=cleanup, abort_cleanup=proof)


def collected_result(folder, item):
    if recoverable(item):
        proof = read_json(folder / "progress.json").get("abort_cleanup")
        if proof:
            return resolved(item, proof)
    return item


def clean_abort(job, digest, temp_root, owned):
    # Also executed on the worker using its original, verified archive.
    import os
    from lurker_build.common.build_cleanup import retire_build_target
    from lurker_build.common.build_temporary import retire_temporary
    from lurker_build.common.records import atomic_json, read_json, sha256_file
    from lurker_build.engine.macos_release import native_path, stopped_before_dmg

    if sha256_file(job / "terminal.json") != digest or read_json(job / "operator.json")["action"] != "abort":
        raise ValueError("native abort receipt changed")
    path = job / "abort-cleanup.json"
    if path.exists():
        return read_json(path)  # A prior release may have lost its SSH reply.
    if not owned:
        raise ValueError("cannot prove the original operation owns the host")
    work = native_path(job) / "work/b04"
    journal = work / "native-build-pipeline"
    process = read_json(work / "native-build-exit/process.json")
    child, image, _ = read_json(job / "terminal.json")["retained"]
    if (journal.resolve(strict=True) != journal or process != {k: child[k] for k in ("pid", "signature", "signature_tz")}
            or image["operation"] != str(journal) or image["reason"] != "protocol"):
        raise ValueError("aborted command identity changed")
    for probe, pid in ((os.kill, read_json(job / "worker.json")["pid"]), (os.killpg, process["pid"])):
        if type(pid) is not int or pid <= 1:
            raise ValueError("invalid aborted command")
        try:
            probe(pid, 0)
        except ProcessLookupError:
            continue
        raise ValueError("aborted Build processes still present")
    if not stopped_before_dmg(journal):
        raise ValueError("cannot exclude a retained Mac image or formatter")
    cleanup = {"target": retire_build_target(job, eligible=True),
               "temporary": retire_temporary(read_json(job / "temporary.json"), eligible=True, temp_root=temp_root)}
    if not all(item["clean"] for item in cleanup.values()):
        raise ValueError("could not verify Build scratch cleanup")
    proof = dict(terminal_sha256=digest, cleanup=cleanup)
    atomic_json(path, proof)
    return proof


def recover(transport, lock, request, job, item, temp_root, timeout):
    if not recoverable(item):
        raise ValueError("not a retained Mac compiler abort")
    owner = lock.inspect()
    if owner is not None and owner != lock.owner():
        raise ValueError("host lock ownership changed after abort")
    code = """
import hashlib, json, sys
from pathlib import Path
tools, expected, job, digest, temp_root, owned = sys.argv[1:]
if hashlib.sha256(Path(tools).read_bytes()).hexdigest() != expected:
    raise ValueError("tool digest mismatch")
sys.path.insert(0, tools)
""" + getsource(clean_abort) + """
print(json.dumps(clean_abort(Path(job), digest, temp_root, owned == 'yes')))
"""
    args = [request["tools_path"], request["tools_sha256"], str(job), hashlib.sha256(json_bytes(item)).hexdigest(),
            str(temp_root), "yes" if owner is not None else "no"]
    proof = json.loads(transport.python(request["python"], code, args, timeout=timeout).stdout)
    result = resolved(item, proof)
    if owner is not None:
        lock.release()
    return result
