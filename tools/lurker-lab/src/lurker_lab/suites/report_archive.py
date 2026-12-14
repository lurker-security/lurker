"""Index the coordinator's published results without running a worker or rendering old templates."""

from hashlib import sha256
from pathlib import Path
import re
from urllib.parse import quote

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from .bundles import VerifiedBundle, load_json, manifest_record, regular_bytes
from .classification import CaseResult, HostEvidence, case_path, check_assignment, package_revision, verified_in_place
from .publication import revisions
from .receipts import host_record
from .report_data import REASONS, presentation_record
from .schema import QA_STATUSES, STATUSES, digest, round_plan, timestamp
from .snapshots import results_record, snapshot_record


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


def case_logs(root, host, bundle, receipt):
    """Link only verified private text logs inside this site's original archive."""
    prefix = "logs/" + sha256(receipt["key"].encode()).hexdigest() + "-"
    names = {step["log"] for step in receipt["steps"] if step["log"] is not None}
    names.update(name for name in bundle.files if name.startswith(prefix) and name.endswith(".txt"))
    links = []
    for name in sorted(names):
        if not re.fullmatch(r"logs/[a-zA-Z0-9_.-]+[.]txt", name):
            raise ValueError("unexpected case log path")
        path = f"hosts/{host}/{bundle.manifest_sha256}/{name}"
        data = regular_bytes(root, path)
        entry = bundle.files[name]
        if len(data) != entry["bytes"] or sha256(data).hexdigest() != entry["sha256"]:
            raise ValueError("case log differs from the verified manifest")
        data.decode("utf-8")
        links.append({"name": name.removeprefix(prefix).removeprefix("logs/"), "bytes": len(data),
                      "url": "../" + quote(f"{root.parent.name}/{root.name}/{path}", safe="/")})
    return links


def published_host(root, plan, plan_hash, source, rows, *, private_logs=False, assignment=None):
    """Cross-check published facts against the specific manifest and receipts they cite."""
    host = source["host"]
    cases = tuple(CaseResult(**row) for row in rows)
    statuses = QA_STATUSES if plan.get("schema") == 3 else STATUSES
    if any(case.status not in statuses or case.reason not in REASONS for case in cases):
        raise ValueError("unknown published outcome")
    if source["transfer"] != "verified":
        return HostEvidence(host, None, cases), {}
    stamp = source["manifest_sha256"]
    raw = regular_bytes(root, f"hosts/{host}/{stamp}/manifest.json")
    if sha256(raw).hexdigest() != stamp:
        raise ValueError("published host manifest has changed")
    manifest = manifest_record(load_json(raw), plan["round"], host, plan_hash)
    bundle = VerifiedBundle(root / "hosts" / host / stamp, stamp, {r["path"]: r for r in manifest["files"]})
    inventory = revision = None
    if any(c.reason not in ("integrity", "RESULT_INTEGRITY_ERROR") for c in cases):
        inventory = host_record(bundle.json("host.json"), plan, host, plan_hash)
        if plan["schema"] == 3:
            check_assignment(inventory, assignment)
            revision = package_revision(bundle, assignment, host, plan["plan"])
    details = {}
    reused = False
    for case in cases:
        if case.status in ("MISSING", "INVALID") or case.reason in ("RESULT_ABSENT", "RESULT_INTEGRITY_ERROR"):
            continue
        name = case_path(case.key)
        if bundle.files.get(name, {}).get("sha256") != digest(case.receipt_sha256):
            raise ValueError("published case digest differs from the manifest")
        receipt = bundle.json(name)
        if (receipt["key"], receipt["round"], receipt["host"], receipt["plan_sha256"]) != (
                case.key, plan["round"], host, plan_hash):
            raise ValueError("published case identity differs from its receipt")
        # A collector can escalate a nominal pass to FAIL for unresolved cleanup.
        escalated = (case.status == "FAIL" and case.reason == "cleanup"
                     and receipt["cleanup"] in ("retained", "unknown"))
        if plan.get("schema") == 3 and case.reason == "script-error":
            escalated = case.status == "ERROR" and (receipt["status"], receipt["reason"]) == ("FAIL", "script-error")
        first = next((step["id"] for step in receipt["steps"] if step["status"] == "FAIL"), None)
        if first != case.first_step or (not escalated and (case.status, case.reason) != (
                receipt["status"], receipt["reason"])):
            raise ValueError("published outcome differs from its receipt")
        details[case.key] = {k: receipt[k] for k in ("artifact_sha256", "cleanup", "duration_ms", "recipe_sha256")}
        if private_logs:
            details[case.key]["logs"] = case_logs(root, host, bundle, receipt)
        if case.status == "BLOCKED":
            if plan["schema"] == 3 and verified_in_place(receipt, inventory["packages"], bundle.json):
                reused = True
            details[case.key]["blocker"] = blocked_observation(bundle, receipt, Path(name).stem)
    return HostEvidence(host, inventory, cases, stamp, product_revision=revision, reused=reused), details


def read_revision(root, plan, plan_hash, revision, *, private_logs=False):
    prefix = f"reports/{revision}/"
    snapshot = snapshot_record(load_json(regular_bytes(root, prefix + "snapshot.json")), plan, plan_hash)
    if snapshot["revision"] != revision:
        raise ValueError("snapshot revision differs from its directory")
    published = regular_bytes(root, prefix + "results.json")
    evidence, details, host_reports = [], {}, {}
    assignments = {}
    if plan["schema"] == 3:
        data = regular_bytes(root, "packages.json")
        if sha256(data).hexdigest() != plan["packages_sha256"]:
            raise ValueError("QA package inventory differs from the round plan")
        assignments = load_json(data)
    for source in snapshot["inputs"]:
        host = source["host"]
        data = regular_bytes(root, prefix + f"hosts/{host}/results.json")
        host_reports[host] = data
        item, observations = published_host(root, plan, plan_hash, source, load_json(data)["cases"],
                                            private_logs=private_logs, assignment=assignments.get(host))
        evidence.append(item)
        details.update(observations)
    result = results_record(plan, plan_hash, snapshot, evidence)
    if json_bytes(result) != published:
        raise ValueError("published round results differ from the host results or frozen plan")
    for item in evidence:
        if host_reports[item.host] != json_bytes(results_record(plan, plan_hash, snapshot, evidence, item.host)):
            raise ValueError("inconsistent published host report")
    result["hosts"] = [row | host_summary(item.inventory) | {"product_revision": item.product_revision}
                       for row, item in zip(result["hosts"], evidence, strict=True)]
    for row, planned in zip(result["cases"], plan["plan"], strict=True):
        row.update(details.get(row["key"], {}))
        if row.setdefault("recipe_sha256", planned["recipe_sha256"]) != planned["recipe_sha256"]:
            raise ValueError("published case recipe differs from the plan")
    return result


def host_summary(inventory):
    if inventory is None:
        return {"platform": None, "cleanup": None, "packages": []}
    return {"platform": " ".join(inventory[k] for k in ("os", "release", "arch")),
            "cleanup": inventory["cleanup"],
            "packages": sorted(p["sha256"] for p in inventory["packages"] if p["kind"] == "package")}


def read_round(root, *, private_logs=False):
    raw = regular_bytes(root, "round.json")
    plan = round_plan(load_json(raw))
    if plan["round"] != root.name or not set(plan["hosts"]) <= set(HOST_IDS):
        raise ValueError("unrecognized round directory or host")
    plan_hash = sha256(raw).hexdigest()
    lock = load_json(regular_bytes(root, "inputs.json"))
    presentation = regular_bytes(root, "presentation.json")
    for path, data in (("round.json", raw), ("presentation.json", presentation)):
        expected = {"path": path, "bytes": len(data), "sha256": sha256(data).hexdigest()}
        if lock["round"] != plan["round"] or [r for r in lock["files"] if r["path"] == path] != [expected]:
            raise ValueError(f"{path} differs from its frozen input lock")
    kind = presentation_record(load_json(presentation), plan["hosts"])["kind"]
    if (root / "reports").is_symlink():
        raise ValueError("linked report directory")
    records = [read_revision(root, plan, plan_hash, n, private_logs=private_logs) for n in revisions(root)]
    campaign = {}
    if root.parent.name == "campaigns":
        from .campaign_catalog import CAMPAIGNS
        raw_inventory = regular_bytes(root, "inventory.json")
        if kind != "campaign" or sha256(raw_inventory).hexdigest() != plan["inventory_sha256"]:
            raise ValueError("invalid campaign inventory")
        selection = load_json(raw_inventory)["selection"]
        if selection.get("disposable") is not True or selection["campaign"] not in CAMPAIGNS or len(plan["hosts"]) != 1:
            raise ValueError("invalid campaign assignment")
        campaign["campaign"] = selection["campaign"]
    return campaign | {name: plan[name] for name in ("round", "created", "product_commit", "suite_commit")} | {
        "plan_sha256": plan_hash, "kind": kind, "hosts": plan["hosts"], "keys": [r["key"] for r in plan["plan"]],
        "revisions": records}


def read_rounds(output_roots, selected=(), *, private_logs=False):
    rounds = {}
    for output in sorted(set(map(Path, output_roots))):
        if not output.is_dir():
            raise ValueError(f"missing site output directory: {output}")
        for group in ("pilots", "rounds", "campaigns"):
            parent = output / group
            if parent.is_symlink():
                raise ValueError(f"linked archive directory: {parent}")
            if not parent.exists():
                continue
            for root in sorted(parent.iterdir()):
                if root.name.startswith(".") or (selected and root.name not in selected):
                    continue
                if root.is_symlink():
                    raise ValueError(f"linked round directory: {root}")
                if not root.is_dir():
                    continue
                if not (root / "round.json").exists():
                    if (root / "reports").exists() or (root / "inputs.json").exists():
                        raise ValueError(f"missing round plan for {root.name}")
                    continue
                try:
                    record = read_round(root, private_logs=private_logs)
                except (ValueError, OSError, KeyError, TypeError) as error:
                    raise ValueError(f"cannot read report for {root.name}: {error}") from error
                if rounds.setdefault(root.name, record) != record:
                    raise ValueError(f"conflicting copies of round {root.name}")
    if missing := sorted(set(selected) - rounds.keys()):
        raise ValueError("unknown report round: " + ", ".join(missing))
    return sorted(rounds.values(), key=lambda r: (timestamp(r["created"]), r["round"]))
