"""Map one verified classification to the canonical summary and detail views."""

import hashlib
import re
import os
from pathlib import Path
from urllib.parse import quote

from lurker_lab.common.assertions import canonical
from lurker_lab.suites.bundles import regular_bytes
from lurker_lab.suites.planning.qualification_scope import FILESYSTEMS
from lurker_lab.suites.receipts import choice
from lurker_lab.suites.schema import PRODUCT_PRESENTATIONS, QA_STATUSES, fields, schema, sequence, text, timestamp
from lurker_lab.suites.snapshots import results_record


OUTCOMES = ("PASS", "FAIL", "BLOCKED", "MISSING", "INVALID")
REASONS = {"AWAITING_RECEIPT": "No case start or terminal receipt is available in this snapshot.",
           "round-aborted": "The operator stopped this round before the case started.",
           "WORKER_STOPPED": "The worker stopped without a terminal receipt. The product outcome is unknown.",
           "WORKER_ERROR": "The worker reported an automation error. The product outcome is unknown.",
           "COLLECTION_TIMEOUT": "The collection deadline expired. The product outcome is unknown.",
           "TRANSFER_ERROR": "Evidence transfer failed. The product outcome is unknown.",
           "DISPATCH_ERROR": "The coordinator could not verify the worker launch. The product outcome is unknown.",
           "PREFLIGHT_BLOCKED": "A required host check prevented launch.",
           "RESULT_ABSENT": "The completed worker did not supply a required case receipt.",
           "RESULT_INTEGRITY_ERROR": "The evidence failed validation. The product outcome is unknown.",
           "SSH_UNREACHABLE": "SSH was unavailable. The product outcome is unknown.",
           "configured": "The site configuration excludes this action.",
           "ok": "All mandatory assertions and cleanup conditions match.",
           "integrity": "The evidence identity, schema, hash or assertion set is invalid.",
           "no-host": "No verified host input is available at the cutoff.",
           "no-receipt": "No terminal receipt is available at the cutoff.",
           "setup": "A required setup capability prevented execution.",
           "device": "A required device assignment prevented execution.",
           "display": "A required native display prevented execution.",
           "dependency": "A required preceding case prevented execution.",
           "assertion": "A product or build assertion failed.",
           "timeout": "A started operation exceeded its deadline.",
           "script-error": "The test script stopped with an execution error.",
           "cleanup": "Required cleanup failed or ownership is uncertain."}
UNAVAILABLE = "\u2014"


def presentation_record(value, hosts):
    if isinstance(value, dict) and value.get("schema") in PRODUCT_PRESENTATIONS:
        fields(value, "schema kind platforms matrix limits labels product_commit")
        choice(value["kind"], {"pilot", "qualification", "campaign"})
        for name in ("platforms", "matrix"):
            if not isinstance(value[name], dict) or set(value[name]) != set(hosts):
                raise ValueError("The report host list differs from the plan")
        for host in hosts:
            text(value["platforms"][host])
            for method, formats in value["matrix"][host].items():
                text(method)
                sequence(formats, text)
        sequence(value["limits"], text)
        for label in value["labels"].values():
            text(label)
        return value
    fields(value, "schema kind platforms matrix limits")
    schema(value["schema"])
    choice(value["kind"], {"pilot", "qualification", "campaign"})
    for name in ("platforms", "matrix"):
        if not isinstance(value[name], dict) or set(value[name]) != set(hosts):
            raise ValueError("frozen report presentation differs from the planned hosts")
    for host in hosts:
        text(value["platforms"][host])
        sequence(value["matrix"][host], text)
        if len(value["matrix"][host]) != len(FILESYSTEMS):
            raise ValueError("scope table must identify all ten filesystems per host")
    sequence(value["limits"], text)
    return value


def local_link(bundle, name, view_root, archive_root):
    if name == "manifest.json":
        data = regular_bytes(bundle.root, name)
        if hashlib.sha256(data).hexdigest() != bundle.manifest_sha256:
            raise ValueError("manifest changed before report rendering")
    else:
        bundle.read(name)
    archive = Path(archive_root).resolve()
    target = (bundle.root / name).resolve(strict=True)
    view = Path(view_root).resolve()
    if not target.is_relative_to(archive) or not view.is_relative_to(archive):
        raise ValueError("report links must remain inside the round archive")
    return quote(os.path.relpath(target, view), safe="/")


def milliseconds(value):
    return str(value) + " ms"


def step_row(value, bundle, view_root, archive_root):
    log = value["log"]
    data = bundle.read(log) if log is not None else b""
    # Require normalized UTF-8 text. Truncate only the final complete character.
    data.decode("utf-8", errors="strict")
    return {"id": value["id"], "status": value["status"], "command": canonical(value["argv"]).decode(),
            "expected": canonical(value["expected"]).decode(), "observed": canonical(value["observed"]).decode(),
            "exit": UNAVAILABLE if value["exit"] is None else str(value["exit"]),
            "duration": milliseconds(value["duration_ms"]), "bytes": len(data),
            "excerpt": data[:4096].decode("utf-8", errors="ignore"),
            "log_url": local_link(bundle, log, view_root, archive_root) if log is not None else None}


CAPABILITY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def blocked_observation(bundle, receipt, stem):
    name = f"evidence/{stem}-blocked-probe.json"
    if name not in receipt["evidence"]:
        return None
    try:
        probe = bundle.json(name)
    except FileNotFoundError:
        # Older portable exports contain case receipts without their probes.
        return None
    capability = probe.get("capability") if isinstance(probe, dict) else None
    if not isinstance(capability, str) or not CAPABILITY_ID.fullmatch(capability):
        return None
    unavailable = probe.get("unavailable") or probe.get("missing")
    if not isinstance(unavailable, (dict, list)):
        return capability
    names = sorted({value for value in unavailable if isinstance(value, str) and CAPABILITY_ID.fullmatch(value)})
    return f"{capability} ({', '.join(names)})" if names else capability


def case_row(case, bundle, view_root, archive_root):
    value = case.observation
    row = {"anchor": "case-" + hashlib.sha256(case.key.encode()).hexdigest(),
           "key": case.key, "status": case.status, "reason": case.reason,
           "first": case.first_step or case.detail or REASONS[case.reason], "artifact": UNAVAILABLE,
           "started": UNAVAILABLE, "ended": UNAVAILABLE, "duration": UNAVAILABLE,
           "cleanup": UNAVAILABLE, "steps": [], "evidence": []}
    if value is not None:
        row.update(artifact=value["artifact_sha256"] or UNAVAILABLE,
                   started=value["started"] or UNAVAILABLE, ended=value["ended"],
                   duration=milliseconds(value["duration_ms"]), cleanup=value["cleanup"],
                   steps=[step_row(item, bundle, view_root, archive_root) for item in value["steps"]],
                   evidence=[(name, local_link(bundle, name, view_root, archive_root)) for name in value["evidence"]])
    return row


def report_data(round_record, plan_sha256, snapshot, evidence, bundles, presentation,
                view_root, archive_root, scope="round"):
    presentation_record(presentation, round_record["hosts"])
    results = results_record(round_record, plan_sha256, snapshot, evidence, scope)
    outcomes = QA_STATUSES if round_record.get("schema") == 3 else OUTCOMES
    selected = [item for item in evidence if scope == "round" or item.host == scope]
    details = {row["key"]: row.get("detail") for row in results["cases"]}
    host_totals = {host["host"]: host for host in results["hosts"]}
    hosts, cases = [], []
    for item in selected:
        total = host_totals[item.host]
        inventory = item.inventory
        bundle = bundles.get(item.host)
        if bundle is not None and bundle.manifest_sha256 != item.manifest_sha256:
            raise ValueError("report bundle differs from the classified snapshot")
        if inventory is not None and bundle is None:
            raise ValueError("classified inventory lacks its verified report bundle")
        elapsed, platform, cleanup, package = UNAVAILABLE, presentation["platforms"][item.host], UNAVAILABLE, UNAVAILABLE
        build = "; ".join(case.key.split("/")[1] + ": " + case.status for case in item.cases
                          if case.key.split("/")[1] in {"B04", "B05"}) or UNAVAILABLE
        if inventory is not None:
            platform = " ".join(inventory[name] for name in ("os", "release", "arch"))
            cleanup = inventory["cleanup"]
            if inventory["retained"]:
                cleanup += ": " + ", ".join(inventory["retained"])
            delta = timestamp(inventory["ended"]) - timestamp(inventory["started"])
            elapsed = milliseconds((delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000)
            package = "; ".join(value["sha256"] for value in inventory["packages"] if value["kind"] == "package") or UNAVAILABLE
            if "candidate_sha256" in round_record and "evidence/candidate-admission.json" in bundle.files:
                candidate = bundle.json("evidence/candidate-admission.json")
                package = candidate.get("sha256", UNAVAILABLE)
                if candidate["status"] == "ready":
                    action = "Verified existing installation" if candidate["installation"] == "verified-in-place" else "Installed saved package"
                    build = action + " from " + candidate["origin_round"]
                else:
                    build = "Candidate blocked. " + candidate["problem"]
        if total.get("installation") == "verified-in-place":
            build = "Verified existing installation. Install and removal untested."
        totals = total["counts"]
        hosts.append({"id": item.host, "platform": platform, "verdict": total["verdict"],
                      "executed": totals["PASS"] + totals["FAIL"], "planned": totals["planned"],
                      "outcomes": "; ".join(status + " " + str(totals[status]) for status in outcomes),
                      "product_revision": item.product_revision,
                      "build": build, "digest": package, "cleanup": cleanup, "elapsed": elapsed,
                      "manifest": local_link(bundle, "manifest.json", view_root, archive_root) if bundle is not None else None})
        if "functional_verdict" in total:
            hosts[-1]["functional_verdict"] = total["functional_verdict"]
        for case in item.cases:
            row = case_row(case, bundle, view_root, archive_root)
            if case.status == "RUNNING" and details[case.key]:
                row["first"] = details[case.key]
            if snapshot["schema"] == 2 and case.status == "BLOCKED" and case.observation:
                stem = hashlib.sha256(case.key.encode()).hexdigest()
                row["first"] = details[case.key] or blocked_observation(bundle, case.observation, stem) or row["first"]
            cases.append(row)
    priority = {status: index for index, status in enumerate(("FAIL", "ERROR", "INVALID", "BLOCKED", "MISSING", "RUNNING", "NOT RUN"))}
    ordinary = {"PASS", "RUNNING", "NOT RUN", "NOT APPLICABLE"} if snapshot["schema"] == 2 else {"PASS"}
    exceptions = sorted((case for case in cases if case["status"] not in ordinary), key=lambda case: (priority[case["status"]], case["key"]))
    limits = list(presentation["limits"])
    if presentation["kind"] == "pilot":
        limits.insert(0, "Development pilot. The selected cases appear in the detailed report.")
    context = {"scope": scope, "round_id": round_record["round"], "verdict": results["verdict"],
               "revision": snapshot["revision"], "cutoff": snapshot["cutoff"],
               "product_commit": round_record["product_commit"], "suite_commit": round_record["suite_commit"],
               "totals": [("Planned", results["counts"]["planned"])] + [(status, results["counts"][status]) for status in outcomes],
               "hosts": hosts, "cases": cases, "exceptions": exceptions[:20], "omitted": max(0, len(exceptions) - 20),
               "filesystems": list(FILESYSTEMS), "matrix": [{"host": item.host, "cells": presentation["matrix"][item.host]} for item in selected],
               "limits": limits, "comparison": ["No comparable baseline"]}
    if "functional_verdict" in results:
        context["functional_verdict"] = results["functional_verdict"]
    return results, context
