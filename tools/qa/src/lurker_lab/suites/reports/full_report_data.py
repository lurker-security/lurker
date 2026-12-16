"""Join the complete report scope to exact case identities across published rounds."""

from collections import Counter, defaultdict
from hashlib import sha256

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.planning.qualification_scope import PLATFORMS
from .report_data import REASONS
from lurker_lab.suites.schema import QA_STATUSES


COLUMNS = QA_STATUSES


def totals(rows):
    states = Counter(row["status"] for row in rows)
    return {"total": len(rows), "executed": states["PASS"] + states["FAIL"],
            "counts": {status: states[status] for status in COLUMNS}}


def history_by_key(rounds):
    records = defaultdict(list)
    for run in rounds:
        for revision in run["revisions"]:
            for case in revision["cases"]:
                records[case["key"]].append(case | {
                    "round": run["round"], "revision": revision["revision"], "cutoff": revision["cutoff"]})
        if not run["revisions"]:
            for key in run["keys"]:
                records[key].append({"key": key, "round": run["round"], "status": "UNPUBLISHED"})
    return records


def case_row(key, category, history, labels, current):
    host, procedure, *dimensions = key.split("/")
    latest = next((r for r in reversed(history) if (r["round"], r.get("revision")) == current), None)
    if latest:
        status = "ERROR" if latest["status"] in {"MISSING", "INVALID"} else latest["status"]
        observation = latest["first_step"] or latest.get("blocker") or latest.get("detail") or REASONS[latest["reason"]]
    elif any("revision" in r for r in history):
        status, observation = "NOT RUN", "Outside the displayed snapshot. See history for previous results."
    elif history:
        status, observation = "NOT RUN", "Selected in a plan with no published snapshot."
    else:
        status = "NOT RUN"
        observation = {"Registered": "Outside the supplied plans.", "Planned": "Awaiting an executable case.",
                       "Optional": "Requires an assigned Mac USB fixture.",
                       "Pilot only": "Development pilot only."}[category]
    return {"key": key, "anchor": "case-" + sha256(key.encode()).hexdigest(),
            "host": host, "procedure": procedure, "title": labels["procedures"].get(procedure, procedure),
            "category": category, "dimensions": dimensions, "status": status, "observation": observation,
            "history": list(reversed(history)), "latest": latest}


def full_report_data(scope, labels, rounds, supplements):
    history = history_by_key(run for run in rounds if "campaign" not in run)
    supplements = {key: list(records) for key, records in supplements.items()}
    for run in rounds:
        if "campaign" not in run:
            continue
        for revision in run["revisions"]:
            cases = revision["cases"]
            statuses = {case["status"] for case in cases}
            status = next(name for name in ("FAIL", "ERROR", "BLOCKED", "RUNNING", "NOT RUN", "PASS") if name in statuses)
            details = [{"name": case["key"] + " · " + (case.get("blocker") or case.get("detail") or case["reason"]),
                        "status": case["status"], "logs": case.get("logs", [])} for case in cases]
            supplements.setdefault(run["campaign"], []).append({
                "host": run["hosts"][0], "scope": run["round"] + " · revision " + str(revision["revision"]),
                "status": status, "details": details, "note": revision["cutoff"],
                "file": "campaigns/" + run["round"] + "/round.json", "sha256": run["plan_sha256"]})
    # read_rounds orders by creation time and then by round ID.
    active = next((run for kind in ("qualification", "pilot") for run in reversed(rounds)
                   if run["kind"] == kind and run["revisions"]), None)
    snapshot = active["revisions"][-1] if active else None
    current = (active["round"], snapshot["revision"]) if active else None
    cases = [case_row(key, scope.get(key, "Historical"), history.get(key, []), labels, current)
             for key in sorted(scope.keys() | history.keys())]
    if active and active["kind"] == "qualification":
        selected = set(active["keys"])
        for row in cases:
            if row["category"] == "Registered" and row["key"] not in selected:
                row["category"] = "EXCLUDED"
    registered = [row for row in cases if row["category"] == "Registered"]
    hosts = []
    for host in HOST_IDS:
        rows = [r for r in registered if r["host"] == host]
        hosts.append({"name": PLATFORMS[host], "id": host, "rows": rows, **totals(rows)})
    families = []
    for prefix, name in labels["families"].items():
        rows = [r for r in registered if r["procedure"].startswith(prefix)]
        families.append({"name": name, "prefix": prefix, **totals(rows),
                         "targets": {r["host"]: r["anchor"] for r in reversed(rows)}})
    snapshots = [s for r in rounds for s in r["revisions"]]
    kinds = Counter(r["kind"] for r in rounds)
    groups = [{"name": group, "checks": [{"id": key, "title": title, "records": supplements.get(key, [])}
                                         for key, title in checks.items()]}
              for group, checks in labels.items() if group not in ("families", "procedures")]
    priority = {"FAIL": 0, "ERROR": 1, "BLOCKED": 2}
    return {"columns": list(COLUMNS), "hosts": hosts, "families": families, "totals": totals(registered),
            "additional": [r for r in cases if r["category"] not in ("Registered", "Historical")],
            "historical": [r for r in cases if r["category"] == "Historical"],
            "exceptions": sorted((r for r in registered if r["status"] in priority),
                                 key=lambda r: (priority[r["status"]], r["key"])),
            "groups": groups, "rounds": list(reversed(rounds)), "published": len(snapshots),
            "active": active, "snapshot": snapshot, "cutoff": snapshot["cutoff"] if snapshot else None,
            "products": len({r["product_commit"] for r in rounds if r["revisions"]}),
            "kinds": {key: kinds[key] for key in ("pilot", "qualification", "campaign")},
            "catalog_count": len(scope)}
