"""Verify a completed DragonFly CLI link refusal after a terminal timeout."""


def refusal_inputs(case, work, evidence):
    op = work / "refuse-symlink"
    record = evidence("A02", "refuse-symlink-terminal")
    resources = [dict(record[role], kind=kind, operation=str(op), reason="timeout")
                 for role, kind in (("guardian", "terminal-guardian"), ("process", "process"))]
    if (case["key"] != "dragonflybsd/A02/none/none/none/file/login-user/cli/none/none/scramble"
            or case["reason"] != "timeout" or case["cleanup"] != "retained"
            or [(s["id"], s["status"]) for s in case["steps"]] != [
                ("installed-artifact-match", "PASS"), ("refuse-symlink", "FAIL")]
            or record["status"] != "timeout" or record["exit"] is not None or record["retained"] is not True
            or record["log"] != str(op / "observed.log") or len(record["argv"]) != 10
            or record["argv"][3:7] != ["cancel", "/usr/local/bin/lurker", "scramble", "payload/link"]
            or evidence("A02", "retained-resources")["resources"] != resources
            or evidence("B06", "package-probe-observation") != {
                "schema": 1, "uncertain": True, "error": "native PKG executable or mapped-file references remain active"}):
        raise ValueError("The original DragonFly link refusal changed.")
    return record


def finished_refusal(request):
    """Check the original terminal and bytes. Never signal a process."""
    import fcntl
    import json
    import os
    from pathlib import Path

    work = Path(request["work"])
    record = request["terminal"]
    operation, payload = work / "refuse-symlink", work / "payload"
    uid = request["uid"]
    if not 0 < os.getuid() == os.geteuid() == uid:
        raise ValueError("The login account changed.")
    for path in (work, operation, payload):
        info = path.lstat()
        if path.resolve(strict=True) != path or info.st_uid != uid or info.st_mode != 0o40700:
            raise ValueError("The private test directory changed.")

    def receipt(name):
        path = operation / (name + ".json")
        info = path.lstat()
        if info.st_uid != uid or info.st_mode != 0o100600 or info.st_nlink != 1 or info.st_size > 65536:
            raise ValueError("The terminal receipt changed.")
        return json.loads(path.read_bytes())

    intent, final = receipt("intent"), receipt("eventual")
    original = record | {"log": str(operation / "terminal.log")}
    if (intent["argv"] != original.pop("argv") or intent["cwd"] != str(work) or receipt("result") != original
            or final["exit"] != 1 or final["process"] != record["process"]):
        raise ValueError("The test command has no matching exit.")
    for role, name in (("guardian", "guardian"), ("process", "child")):
        pid = record[role]["pid"]
        if type(pid) != int or pid <= 1 or receipt(name) != record[role]:
            raise ValueError("The original process identity changed.")
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        raise ValueError("An original process ID is still in use.")

    source, link = payload / "target", payload / "link"
    if sorted(os.listdir(payload)) != ["link", "target"] or os.readlink(link) != str(source):
        raise ValueError("The refusal link changed.")
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if (info.st_mode != 0o100600 or info.st_uid != uid or info.st_nlink != 1
                or [info.st_dev, info.st_ino, info.st_size] != list(map(int, record["argv"][7:]))):
            raise ValueError("The original test file changed.")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.read(descriptor, 135169) != bytes(range(256)) * 528 or not os.path.samestat(info, source.lstat()):
            raise ValueError("The refusal did not preserve the original bytes.")
    finally:
        os.close(descriptor)
    return final
