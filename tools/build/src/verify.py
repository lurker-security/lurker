"""Offline Build acceptance against an independently located package directory."""

from collections import Counter
from copy import deepcopy
from pathlib import Path
import re

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.packages import release_metadata, validate_manifest
from lurker_lab.common.records import read_json, sha256_file
from .collect import matches, verify_release
from .report import exit_code, render


def verify_host(root, name, plan, item, packages, directory, *, collected=False):
    plan = plan | plan.get("reused", {}).get(name, {})
    if item["host"] != name or item["operation"] != plan["operation"]:
        raise ValueError("unexpected host or operation")
    if item["status"] not in {"PASS", "FAIL", "ERROR", "BLOCKED"}:
        raise ValueError("unknown Build outcome")
    folder = root / "hosts" / name
    counts = Counter()
    native = deepcopy(item)
    for stage in native["stages"]:
        logs = {}
        for log in stage["logs"]:
            path = log["path"]
            if (path in logs or not re.fullmatch(r"logs/[a-z0-9-]+\.txt", path)
                    or not log.pop("available", collected) or not matches(folder / path, log["bytes"], log["sha256"])):
                raise ValueError("unavailable or damaged Build log")
            logs[path] = log["sha256"]
        for command in stage["commands"]:
            if command["log"] not in logs:
                raise ValueError("command missing verified log")
            counts[command["label"]] += 1
    if item["status"] == "PASS":
        if (read_json(folder / "terminal.json") != native or read_json(folder / "collected.json") != native):
            raise ValueError("published result differs from native receipt")
        verify_release(plan, name, native)
        if counts["native-build-exit"] != 1 or counts["native-package-exit"] != int(name != "macos"):
            raise ValueError("unexpected release or packaging command count")
        package = packages.get(name)
        if (package != item["package"] or (directory / name).is_symlink()
                or not matches(directory / package["path"], package["bytes"], package["sha256"])):
            raise ValueError("relocated package differs from recorded release")
        if name == "netbsd" and "hammer2" in plan:
            companion = item["hammer2"]
            if (counts["hammer2-package-exit"] != 1
                    or not matches(directory / plan["hammer2"], companion["bytes"], companion["sha256"])):
                raise ValueError("relocated HAMMER2 package differs from recorded release")
    elif name in packages:
        raise ValueError("nonpassing target contributed a package")
    return {"status": item["status"], "verification": "PASS", "problem": item.get("problem"), "release_commands": counts["native-build-exit"],
            "packaging_commands": counts["native-package-exit"], "sha256": packages.get(name, {}).get("sha256"),
            "lock_retained": item.get("lock_retained")}


def verify(root, directory):
    root, directory = Path(root), Path(directory)
    plan = read_json(root / "plan.json")
    if sha256_file(root / "plan.json") != read_json(root / "plan-sha256.json")["sha256"]:
        raise ValueError("Build plan changed")
    results = read_json(root / "results.json")
    if plan.get("controls"):
        raise ValueError("source validation has no release packages")
    if results.get("reused") != plan.get("reused"):
        raise ValueError("Build package origins changed")
    if (root.name != plan["operation"] or set(results["hosts"]) != set(HOST_IDS)
            or any(results[key] != plan[key] for key in ("operation", "product", "tools", "version", "lockfile_sha256"))):
        raise ValueError("Build results differ from planned inputs")
    if (root / "report.html").read_bytes() != render(results):
        raise ValueError("Build HTML replay differs")
    if directory.is_symlink() or (directory / "manifest.json").is_symlink():
        raise ValueError("linked portable manifest or directory")
    manifest = read_json(directory / "manifest.json")
    origins = {key: manifest.pop(key, None) for key in ("build", "origins")}
    packages = validate_manifest(manifest)
    if origins != release_metadata(plan, packages):
        raise ValueError("published package origins differ from Build")
    hosts = {}
    for name in HOST_IDS:
        item = results["hosts"][name]
        try:
            hosts[name] = verify_host(root, name, plan, item, packages, directory)
        except (OSError, ValueError, TypeError, KeyError) as error:
            hosts[name] = {"status": "ERROR", "build_status": item["status"],
                           "verification": "ERROR", "verification_error": str(error)}
    code = exit_code(results)
    if code == 0 and any("verification_error" in host for host in hosts.values()):
        code = 2
    return {"operation": root.name, "offline_replay": True, "hosts": hosts, "exit": code}
