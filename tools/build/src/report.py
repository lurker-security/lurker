"""Publish verified packages and replayable Build evidence in target order."""

from copy import deepcopy
import hashlib
from html import escape
import json
from pathlib import Path
import re

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.packages import publish_manifest
from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes
from .collect import matches
from .pipeline import package_name


def exit_code(results):
    statuses = {item["status"] for item in results["hosts"].values()}
    return 1 if "FAIL" in statuses else 0 if statuses == {"PASS"} else 2


def render(results):
    def text(value):
        return escape(str(value))

    def detail(value):
        return "<pre>" + text(json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False)) + "</pre>"

    rows = []
    for name in HOST_IDS:
        item = results["hosts"][name]
        status = item["status"]
        parts = [text(item.get("problem", "")), text(item.get("collection_error", ""))]
        if item.get("lock_retained"):
            parts.append("<strong>Host lock retained</strong>")
        if item.get("identity"):
            parts.append(detail(item["identity"]))
        for stage in item["stages"]:
            parts.append(f'<h3>{text(stage["stage"])} · {text(stage["status"])}</h3>')
            for log in stage["logs"]:
                path = log["path"]
                if re.fullmatch(r"logs/[a-z0-9-]+\.txt", path) and log.get("available"):
                    parts.append(f'<a href="hosts/{name}/{path}">{path}</a>')
            parts.append("<details><summary>Commands, checks and log digests</summary>" + detail(stage) + "</details>")
        for label in ("tools", "cleanup", "retained"):
            if item.get(label):
                parts.append(f"<details><summary>{label.title()}</summary>{detail(item[label])}</details>")
        package = detail(item["package"]) if item.get("package") else "—"
        if item.get("hammer2"):
            package += detail(item["hammer2"])
        rows.append(f'<tr><th>{name}</th><td class="{text(status)}">{text(status)}</td>'
                    f'<td>{"<br>".join(filter(None, parts))}</td><td>{package}</td></tr>')
    return ("""<!doctype html><html lang="en"><meta charset="utf-8"><title>Lurker Build</title>
<style>body{font:16px system-ui;margin:3%;color:#17243a}table{border-collapse:collapse;width:100%}
td,th{padding:12px;text-align:left;vertical-align:top;border-bottom:1px solid #ccd4db}
thead{background:#edf2fa}pre,td{white-space:pre-wrap;overflow-wrap:anywhere}
.PASS{color:#006447}.FAIL,.ERROR{color:#ad2238}.BLOCKED{color:#885900}summary{cursor:pointer}</style>
<h1>Lurker Build</h1>""" + detail({k: v for k, v in results.items() if k != "hosts"}) +
            "<table><thead><tr><th>Target</th><th>Status</th><th>Evidence</th><th>Package</th></tr></thead>"
            "<tbody>" + "".join(rows) + "</tbody></table></html>\n").encode()


def publish(root, plan, records):
    results = {key: plan[key] for key in ("schema", "operation", "version", "product", "tools", "lockfile_sha256")}
    if "reused" in plan:
        results["reused"] = plan["reused"]
    hosts = results["hosts"] = {}
    packages = {}
    output = None if plan.get("controls") else Path(plan["output"])
    if output is None:
        results["controls"] = plan["controls"]
    for name in HOST_IDS:
        item = hosts[name] = deepcopy(records[name])
        problems = []
        for stage in item["stages"]:
            for log in stage["logs"]:
                path = log["path"]
                log["available"] = bool(re.fullmatch(r"logs/[a-z0-9-]+\.txt", path) and
                                        matches(root / "hosts" / name / path, log["bytes"], log["sha256"]))
                if not log["available"]:
                    problems.append("missing or damaged Build log")
        if output is not None and item["status"] == "PASS":
            package = item["package"]
            if (package["path"] != package_name(name) or (output / name).is_symlink()
                    or not matches(output / package["path"], package["bytes"], package["sha256"])):
                problems.append("missing or damaged package")
            elif name == "netbsd" and "hammer2" in plan:
                companion = item.get("hammer2")
                if (not companion or companion["path"] != plan["hammer2"]
                        or not matches(output / plan["hammer2"], companion["bytes"], companion["sha256"])):
                    problems.append("missing or damaged HAMMER2 package")
            if not problems:
                packages[name] = package
        if problems:
            item.setdefault("collection_error", ", ".join(sorted(set(problems))))
            if item["status"] == "PASS":
                item.update(status="ERROR", package=None)
    if output is not None:
        publish_manifest(output, packages, plan=plan)
    snapshot = hashlib.sha256(json_bytes(results)).hexdigest()
    atomic_json(root / "snapshots" / (snapshot + ".json"), results)
    atomic_json(root / "results.json", results)
    atomic_bytes(root / "report.html", render(results))
    return exit_code(results)
