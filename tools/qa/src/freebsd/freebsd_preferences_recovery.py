"""Verify a late create or a failed folder mount before release of a private backing file."""

import hashlib
import inspect
import re

from lurker_lab.common.records import atomic_json, load_json
from ..classification import case_path
from ..packages.retained_host import run
from .freebsd_plain_ufs2 import administrator_plain_ufs2_source
from .freebsd_preferences import (freebsd_directory_lifecycle_recipe, freebsd_directory_profile_recipe,
                                  freebsd_preferences_recipe)


def profile_close(target, job, evidence, root, reason):
    from types import SimpleNamespace
    from ..directories.cryfs_profile_close import BSD_PATHS, bsd_profile_command
    from .freebsd_folder_close import profile_failure

    terminal = evidence("V09", "cryfs-profile-terminal")
    point = str(job / "payload/mount")
    wrapper = target.request
    tools = SimpleNamespace(tools={"python": wrapper["python"]}, tools_archive=wrapper["tools_path"],
                            tools_sha256=wrapper["tools_sha256"])
    command = ["/usr/bin/env", "CRYFS_FRONTEND=noninteractive", "CRYFS_NO_UPDATE_CHECK=1",
               "CRYFS_LOCAL_STATE_DIR=" + str(job / "home/cryfs-profile"), BSD_PATHS["FreeBSD"][0],
               "--foreground", "-o", "ro", root + "/vault", point]
    if (terminal["argv"] != bsd_profile_command(tools, evidence("V09", "mount-observer"), command)
            or terminal["log"] != str(job / "cryfs-profile/observed.log") or profile_failure(terminal) != reason
            or reason == "assertion" and not evidence("V09", "preferences-cleanup-error")["problem"].startswith("[Errno 6]")
            or reason == "timeout" and evidence("V09", "failed-mount-backing-observation") !=
            evidence("V09", "preferences-prepare-backing-observation")):
        raise ValueError("The original CryFS metadata check changed.")
    return dict(point=point, profile=[terminal["guardian"]["pid"], terminal["process"]["pid"]])


def preferences_inputs(target, case, evidence, install):
    _, code, backend, filesystem, *_ = case["key"].split("/")
    if backend != "cryfs" and (backend != "cryptomator" or code != "V02" or case["reason"] != "assertion"):
        raise ValueError("The failed directory method or operation differs.")
    if code == "V02":
        recipe = freebsd_directory_lifecycle_recipe(backend, filesystem)
        phase = "write"
    elif code == "V09":
        recipe = freebsd_directory_profile_recipe("cryfs")
    else:
        recipe = freebsd_preferences_recipe("cryfs")
        phase = "first"
    job = target.job / case_path(case["key"]).removesuffix(".json")
    transaction = hashlib.sha256((target.owner["token"] + case["key"]).encode()).hexdigest()[:32]
    prepared = evidence(code, "preferences-prepare-backing-observation")
    python = evidence(code, "preferences-prepare-backing-command")["argv"][3]
    result = evidence(code, "create-terminal")
    resources = evidence(code, "retained-resources")["resources"]
    root = f"/srv/build/lurker/protected/lab/plain-{filesystem}/{transaction}/backing/data"
    backing = dict(kind="freebsd-preferences-backing", reason="protocol", transaction=transaction)
    if (case["key"] != recipe["key"] or case["status"] != "FAIL"
            or not re.fullmatch(r"/usr/local/bin/python3\.[0-9]+", python)
            or prepared["transaction"] != transaction or prepared["status"] != "ready"
            or prepared["directory"]["path"] != root
            or result["argv"] != ["/usr/local/bin/lurker", "create", "--method", backend, root + "/vault"]
            or result["log"] != str(job / "create/observed.log") or result["prompts"] != 2):
        raise ValueError("The original folder create and backing records differ.")
    claim = dict(transaction=transaction, terminal=result, prepared=prepared, filesystem=filesystem)
    steps = [(s["id"], s["status"]) for s in case["steps"]]
    start = ["installed-artifact-match"]
    if code == "V02":
        start.append("pinned-inputs-match")
    start += ["native-inventory-readable", f"plain-{filesystem}-backing"]
    if code == "V09":
        start += ["create-terminal-protocol", "create-exit", "ciphertext-directory-owned",
                  "cryfs-profile-source-ready"]
        failed = "cryfs-profile-terminal-protocol"
        if case["reason"] == "assertion":
            start.append(failed)
            failed = "cryfs-profile-exit"
        if (case["reason"] not in {"assertion", "timeout"} or resources != [backing] or result["status"] != "completed"
                or result["exit"] != 0 or result["retained"] is not False or result["terminal_eof"] is not True
                or any(path.endswith("-cleanup-failed-mount-close-command.json") for path in case.get("evidence", []))
                or steps != [(name, "PASS") for name in start] + [(failed, "FAIL")]):
            raise ValueError("The failed CryFS profile records differ.")
        claim["close"] = profile_close(target, job, evidence, root, case["reason"])
    elif case["reason"] == "timeout":
        expected = [dict(result[role], kind=kind, operation=str(job / "create"), reason="timeout")
                    for role, kind in (("guardian", "terminal-guardian"), ("process", "process"))]
        if (steps != [(name, "PASS") for name in start] + [("create-terminal-protocol", "FAIL")]
                or resources != expected + [backing] or result["status"] != "timeout"
                or result["protocol_error"] != "deadline" or result["retained"] is not True or result["exit"] is not None):
            raise ValueError("The original CryFS timeout records differ.")
    else:
        mount = evidence(code, phase + "-terminal")
        point = str(job / "payload/mount")
        start += ["create-terminal-protocol", "create-exit", "ciphertext-directory-owned",
                  phase + "-terminal-protocol"]
        if backend == "cryfs":
            start.append(phase + "-exit")
            failed = phase + "-mount-identified"
            if not evidence(code, phase + "-mount-error")["problem"].startswith("[Errno 6]"):
                raise ValueError("The unreadable CryFS mount error differs.")
        else:
            failed = phase + "-exit"
            if evidence(code, "preferences-cleanup-error")["problem"] != "FreeBSD session differs from the native folder mount":
                raise ValueError("The managed startup failure differs.")
        if (case["reason"] != "assertion" or resources != [backing]
                or steps != [(name, "PASS") for name in start] + [(failed, "FAIL")]
                or mount["argv"] != ["/usr/local/bin/lurker", "mount", "--method", backend, root + "/vault", point]
                or mount["log"] != str(job / phase / "observed.log") or mount["prompts"] != 1
                or result["exit"] != 0 or mount["exit"] != (1 if backend == "cryptomator" else 0)
                or any(r["status"] != "completed" or r["retained"] is not False
                       or r["protocol_valid"] is not True or r["terminal_eof"] is not True for r in (result, mount))):
            raise ValueError("The failed folder mount records differ.")
        claim["close"] = dict(point=point)
    if "close" in claim:
        binary = evidence("B05", "package-inventory")["files"]["usr/local/bin/lurker"]
        claim["close"].update(backend=backend, source=root + "/vault", uid=target.owner["uid"],
                              device=prepared["directory"]["device"], sha256=binary["sha256"])
    return python, install, claim, evidence(code, "preferences-storage-before")


def completion(request):
    import json
    import os
    from pathlib import Path

    result = request["terminal"]
    root = Path(result["log"]).parent
    if root.resolve(strict=True) != root or root.lstat().st_uid != os.getuid():
        raise ValueError("The original terminal directory changed.")
    for name in ("guardian", "process"):
        pid = result[name]["pid"]
        if type(pid) is not int or pid <= 1:
            raise ValueError("The original process ID is invalid.")
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        raise ValueError("The original terminal still has a process.")
    receipt = root / "eventual.json"
    info = receipt.lstat()
    if info.st_mode != 0o100600 or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_size > 4096:
        raise ValueError("The terminal receipt changed.")
    end = json.loads(receipt.read_bytes())
    if (end["schema"] != 1 or end["process"] != result["process"] or end["exit"] != 0
            or end["ended"] < result["ended"]):
        raise ValueError("The original create did not finish normally.")
    return end


def release_backing(target, python, claim):
    program = "import json, sys\n" + inspect.getsource(completion) + "\nprint(json.dumps(completion(json.load(sys.stdin))))"
    if "close" in claim:
        end = dict(close=claim["close"])
    else:
        end = run(target, python, program, {"terminal": claim["terminal"]})
    packet = dict(schema=1, transaction=claim["transaction"], lock=target.owner)
    source = administrator_plain_ufs2_source(claim.get("filesystem", "ufs2"))
    marker = target.output / "completed-create.json"
    if not marker.exists():
        if run(target, python, source, packet | dict(action="observe"), admin=True) != claim["prepared"]:
            raise ValueError("The original backing changed after creation.")
        if "close" in claim:
            from .freebsd_folder_close import close_program
            closed = run(target, python, close_program(), claim["close"], timeout=420)
            if closed != {"closed": True, "source": claim["close"]["source"]}:
                raise ValueError("The original folder mount is unresolved.")
            atomic_json(target.output / (claim["close"]["backend"] + "-close.json"), closed)
        atomic_json(marker, end)
    elif load_json(marker.read_bytes()) != end:
        raise ValueError("The late create record changed.")
    proof = run(target, python, source, packet | dict(action="retire"), admin=True)
    if (proof["transaction"] != claim["transaction"] or proof["status"] != "retired"
            or proof["release"]["kernel_mds"] != 0 or proof["release"]["process_references"] != 0):
        raise ValueError("The original backing is unresolved.")
    atomic_json(target.output / "retired-backing.json", proof)
