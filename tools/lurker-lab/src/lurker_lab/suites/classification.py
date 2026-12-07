"""Assign report outcomes from verified native evidence and frozen recipes."""

from dataclasses import dataclass, replace
import hashlib

from .receipts import host_record, receipt
from .schema import STATUSES, timestamp


INVALID_EVIDENCE = (ValueError, OSError, KeyError, TypeError, RecursionError)


def case_path(key):
    return "cases/" + hashlib.sha256(key.encode("utf-8")).hexdigest() + ".json"


@dataclass(frozen=True)
class CaseResult:
    key: str
    status: str
    reason: str
    receipt_sha256: str | None = None
    first_step: str | None = None
    observation: dict | None = None

    def public(self):
        return {name: getattr(self, name) for name in ("key", "status", "reason", "receipt_sha256", "first_step")}


@dataclass(frozen=True)
class HostEvidence:
    host: str
    inventory: dict | None
    cases: tuple
    manifest_sha256: str | None = None
    error: str | None = None


def unavailable(round_record, host, invalid=False, error=None):
    status, reason = ("INVALID", "integrity") if invalid else ("MISSING", "no-host")
    return HostEvidence(host, None, tuple(CaseResult(row["key"], status, reason)
                        for row in round_record["plan"] if row["host"] == host), error=error)


def classify_host(round_record, plan_sha256, host, bundle, recipes, cutoff):
    """A bundle must already pass whole-tree verification before this function."""
    cutoff_time = timestamp(cutoff)
    rows = [row for row in round_record["plan"] if row["host"] == host]
    for row in rows:
        if row["recipe_sha256"] not in recipes:
            raise ValueError("frozen recipe is unavailable before evidence evaluation")
    expected_files = {case_path(row["key"]): row for row in rows}
    try:
        inventory = host_record(bundle.json("host.json"), round_record, host, plan_sha256)
        if any(name.startswith("cases/") and name not in expected_files for name in bundle.files):
            raise ValueError("host published an unplanned case key")
        loaded = {}
        planned_keys = {row["key"] for row in rows}
        for name in expected_files:
            if name not in bundle.files:
                continue
            try:
                value = bundle.json(name)
            except INVALID_EVIDENCE:
                value = None
            if isinstance(value, dict) and "key" in value:
                if not isinstance(value["key"], str) or value["key"] not in planned_keys:
                    raise ValueError("host receipt identifies an unplanned key")
            loaded[name] = value
    except INVALID_EVIDENCE as error:
        return replace(unavailable(round_record, host, invalid=True, error=str(error)),
                       manifest_sha256=bundle.manifest_sha256)
    cases = []
    for name, row in expected_files.items():
        if name not in loaded:
            cases.append(CaseResult(row["key"], "MISSING", "no-receipt"))
            continue
        value = loaded[name]
        receipt_sha256 = bundle.files[name]["sha256"]
        recipe = recipes[row["recipe_sha256"]]
        try:
            receipt(value, row, round_record, plan_sha256, recipe["assertions"])
            if timestamp(value["ended"]) > cutoff_time:
                cases.append(CaseResult(row["key"], "MISSING", "no-receipt"))
                continue
            references = value["evidence"] + [step["log"] for step in value["steps"] if step["log"] is not None]
            if any(path not in bundle.files for path in references):
                raise ValueError("receipt references unpublished evidence")
            for step in value["steps"]:
                if step["log"] is not None:
                    bundle.read(step["log"]).decode("utf-8", errors="strict")
            artifact = value["artifact_sha256"]
            kind = recipe["artifact_kind"]
            if artifact is not None:
                if not any(item["sha256"] == artifact and item["kind"] == kind for item in inventory["packages"]):
                    raise ValueError("receipt artifact differs from the native inventory")
            elif kind != "none" and value["status"] == "PASS":
                raise ValueError("executed passing case lacks its relevant artifact")
            status, reason = value["status"], value["reason"]
            if value["cleanup"] in {"retained", "unknown"} and status != "BLOCKED":
                status = "FAIL"
                if reason != "timeout":
                    reason = "cleanup"
            first = next((step["id"] for step in value["steps"] if step["status"] == "FAIL"), None)
            cases.append(CaseResult(row["key"], status, reason, receipt_sha256, first, value))
        except INVALID_EVIDENCE:
            cases.append(CaseResult(row["key"], "INVALID", "integrity", receipt_sha256))
    # Validate dependency claims after classifying every receipt, independent of order.
    dependencies = {row["key"]: row["requires"] for row in rows}
    resolved, pending = {}, list(cases)
    while pending:
        remaining = []
        for case in pending:
            required = dependencies[case.key]
            if any(key not in resolved for key in required):
                remaining.append(case)
                continue
            if case.status in {"PASS", "FAIL"} and any(resolved[key].status != "PASS" for key in required):
                case = replace(case, status="INVALID", reason="integrity", observation=None)
            elif case.status == "BLOCKED" and case.reason == "dependency" and all(resolved[key].status == "PASS" for key in required):
                case = replace(case, status="INVALID", reason="integrity", observation=None)
            resolved[case.key] = case
        if len(remaining) == len(pending):
            raise ValueError("unresolved frozen dependency graph")
        pending = remaining
    return HostEvidence(host, inventory, tuple(resolved[case.key] for case in cases), bundle.manifest_sha256)


def counts(cases):
    result = {"planned": len(cases), **{status: 0 for status in STATUSES}}
    for case in cases:
        result[case.status] += 1
    return result


def verdict(cases, unresolved=False):
    totals = counts(cases)
    if totals["FAIL"]:
        return "FAIL"
    if unresolved or not cases or any(totals[status] for status in ("INVALID", "MISSING", "BLOCKED")):
        return "INCOMPLETE"
    return "PASS"
