"""Release a timed-out read-only RPM check before any package transaction."""

from inspect import getsource
from pathlib import Path

from lurker_lab.common.formats.linux_payload import PUBLIC
from lurker_lab.common.records import atomic_json
from ..classification import case_path
from ..packages.retained_host import run
from .linux_install import rpm_audit


def audit_closed(request):
    import json
    import os
    from pathlib import Path

    work = Path(request["work"])
    root = work / "initial-package-audit"
    record = request["command"]
    if (root.resolve(strict=True) != root or root.stat().st_uid != os.getuid()
            or json.loads((root / "process.json").read_bytes()) != record["process"]
            or json.loads((root / "result.json").read_bytes()) != record
            or any(os.path.lexists(work / name) for name in ("package-prepare", "package-install"))
            or any(os.path.lexists(p) for p in request["paths"])):
        return False
    pid = record["process"]["pid"]
    if type(pid) is not int or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def failed_install(summary, host):
    return (summary["scope"] == host and summary["verdict"] == "INCOMPLETE"
            and [(row["id"], row["status"]) for row in summary["operations"]] == [("B05", "FAIL"), ("B06", "BLOCKED")]
            and all(row["status"] in {"BLOCKED", "NOT APPLICABLE"} for row in summary["cases"]))


def release_audit(target):
    host, bundle = target.identity.host_id, target.bundle
    keys = {row["id"]: row["key"] for row in target.plan["plan"]
            if row["host"] == host and row["id"] in {"B05", "B06"}}
    prefix = Path(case_path(keys["B05"])).stem
    if (not failed_install(bundle.json("report/results.json"), host)
            or set(bundle.json("host.json")["retained"]) != {prefix, "native-process-ownership"}):
        return False
    case = bundle.json(case_path(keys["B05"]))
    final = bundle.json(case_path(keys["B06"]))

    def evidence(name):
        path = "evidence/" + prefix + "-" + name + ".json"
        if path not in case["evidence"]:
            raise ValueError("The initial RPM check lacks its observation.")
        return bundle.json(path)

    check = evidence("initial-package-audit-command")
    work = target.job / "cases" / prefix
    resource = dict(check["process"], kind="process", reason="timeout", operation=str(work / "initial-package-audit"))
    if (case["status"] != "FAIL" or case["cleanup"] != "unknown" or case["plan_sha256"] != target.sha
            or final["status"] != "BLOCKED" or final["reason"] != "dependency"
            or check["argv"] != rpm_audit() or check["status"] != "timeout"
            or check["retained"] is not True or check["exit"] is not None
            or evidence("retained-resources")["resources"] != [resource]
            or evidence("initial-installation") != dict(query="package lurker is not installed\n", query_exit=1,
                                                        audit="", audit_exit=None, conflicts=[])):
        raise ValueError("The retained operation is not the initial read-only RPM check.")
    with target.restore(None) as pending:
        if pending:
            packet = dict(work=str(work), command=check, paths=["/usr/lib/lurker", *sorted("/" + p for p in PUBLIC)])
            script = "import sys,json\n" + getsource(audit_closed) + "\nprint(json.dumps(audit_closed(json.load(sys.stdin))))"
            if run(target, "/usr/bin/python3", script, packet) is not True:
                raise ValueError("The RPM check is still active or the installation changed.")
            atomic_json(target.output / "audit.json", dict(closed=True, installation_started=False))
    return True
