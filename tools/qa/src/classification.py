"""Assign report outcomes from verified native evidence and frozen recipes."""

from dataclasses import dataclass, replace
import hashlib

from .receipts import host_record, receipt
from .desktop.screenshots import check_images
from .schema import digest
from .schema import QA_STATUSES, STATUSES, timestamp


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
    detail: str | None = None

    def public(self):
        row = {name: getattr(self, name) for name in ("key", "status", "reason", "receipt_sha256", "first_step")}
        if self.detail is not None:
            row["detail"] = self.detail
        return row


@dataclass(frozen=True)
class HostEvidence:
    host: str
    inventory: dict | None
    cases: tuple
    manifest_sha256: str | None = None
    error: str | None = None
    product_revision: str | None = None
    reused: bool = False


def unavailable(round_record, host, invalid=False, error=None):
    status, reason = ("INVALID", "integrity") if invalid else ("MISSING", "no-host")
    if round_record.get("schema") == 3:
        status, reason = "ERROR", "RESULT_INTEGRITY_ERROR" if invalid else "SSH_UNREACHABLE"
    return HostEvidence(host, None, tuple(CaseResult(row["key"], status, reason)
                        for row in round_record["plan"] if row["host"] == host), error=error)


COLLECTION_ERRORS = {"WORKER_STOPPED", "WORKER_ERROR", "COLLECTION_TIMEOUT", "SSH_UNREACHABLE",
                     "RESULT_INTEGRITY_ERROR", "TRANSFER_ERROR", "DISPATCH_ERROR"}


def pending_cases(round_record, host, current_key=None, reason="AWAITING_RECEIPT"):
    return HostEvidence(host, None, tuple(CaseResult(row["key"], "RUNNING" if row["key"] == current_key else "NOT RUN", reason)
                        for row in round_record["plan"] if row["host"] == host))


def collection_error(round_record, host, reason):
    if reason not in COLLECTION_ERRORS or round_record["schema"] != 3:
        raise ValueError("unknown QA collection error")
    return HostEvidence(host, None, tuple(CaseResult(row["key"], "ERROR", reason)
                        for row in round_record["plan"] if row["host"] == host))


def preflight_block(round_record, host, detail):
    cases = tuple(CaseResult(row["key"], "BLOCKED", "PREFLIGHT_BLOCKED", detail=detail)
                  for row in round_record["plan"] if row["host"] == host)
    return HostEvidence(host, None, cases)


def verified_in_place(value, artifacts, read):
    """Admit a product prerequisite without awarding any installer assertion."""
    if (value["status"] != "BLOCKED" or value["reason"] != "setup" or value["steps"]
            or value["key"].split("/")[1] != "B05" or value["cleanup"] != "not-needed"):
        return False
    prefix = "evidence/" + hashlib.sha256(value["key"].encode()).hexdigest()
    names = [prefix + suffix for suffix in ("-blocked-probe.json", "-existing-installation.json", "-package-inventory.json")]
    if not set(names).issubset(value["evidence"]):
        return False
    try:
        probe, files, package = map(read, names)
        sha = value["artifact_sha256"]
        return (probe == {"capability": "isolated-installation", "mode": "verified-in-place", "sha256": sha}
                and files["admin_owned"] is True and files["bytes_match"] is True
                and package["sha256"] == sha and package["files"]
                and {"kind": "installed", "name": "verified-in-place", "sha256": sha, "bytes": package["bytes"]} in artifacts)
    except INVALID_EVIDENCE:
        return False


def check_assignment(inventory, assignment):
    """Reject internally consistent receipts for a different package."""
    artifacts = inventory["packages"]
    if "problem" in assignment:
        if artifacts:
            raise ValueError("unassigned package in native inventory")
        return
    expected = {"name": "assigned-package", "kind": "package",
                "sha256": assignment["sha256"], "bytes": assignment["bytes"]}
    if expected not in artifacts or any(
            item["kind"] not in {"package", "installed"} or item["sha256"] != expected["sha256"]
            or item["bytes"] != expected["bytes"] for item in artifacts):
        raise ValueError("native inventory differs from the frozen package assignment")


def package_revision(bundle, assignment, host, rows):
    """Never infer a common source commit across independently supplied packages."""
    declared = assignment.get("product_commit")
    for row in rows:
        if row["host"] != host or row["id"] != "B05":
            continue
        path = "evidence/" + hashlib.sha256(row["key"].encode()).hexdigest() + "-package-inventory.json"
        if path not in bundle.files:
            continue
        inspected = bundle.json(path)
        embedded = inspected["embedded_commit"]
        if embedded is not None:
            digest(embedded, git=True)
        if (inspected["host"] != host or any(inspected[k] != assignment[k] for k in ("path", "sha256", "bytes"))
                or declared and embedded and declared != embedded
                or inspected["product_commit"] != (embedded or declared)):
            raise ValueError("native inspection differs from the assigned package")
        return embedded or declared
    return declared


def classify_host(round_record, plan_sha256, host, bundle, recipes, cutoff, *, assignment=None):
    """A bundle must already pass whole-tree verification before this function."""
    cutoff_time = timestamp(cutoff)
    rows = [row for row in round_record["plan"] if row["host"] == host]
    for row in rows:
        if row["recipe_sha256"] not in recipes:
            raise ValueError("frozen recipe is unavailable before evidence evaluation")
    revision = None
    expected_files = {case_path(row["key"]): row for row in rows}
    try:
        inventory = host_record(bundle.json("host.json"), round_record, host, plan_sha256)
        change = None
        if "evidence/kernel-change.json" in bundle.files:
            change = bundle.json("evidence/kernel-change.json")
            if (change["before"] != inventory["release"] or change["after"] == change["before"]
                    or change["key"] != bundle.json("evidence/interruption.json")["current"]["key"]):
                raise ValueError("The kernel change differs from the interrupted case.")
        if round_record["schema"] == 3:
            check_assignment(inventory, assignment)
            revision = package_revision(bundle, assignment, host, rows)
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
            if change and change["key"] == row["key"]:
                cases.append(CaseResult(row["key"], "ERROR", "KERNEL_CHANGED",
                                        detail=f"Kernel changed from {change['before']} to {change['after']}."))
                continue
            cases.append(CaseResult(row["key"], "MISSING", "no-receipt"))
            continue
        value = loaded[name]
        receipt_sha256 = bundle.files[name]["sha256"]
        recipe = recipes[row["recipe_sha256"]]
        try:
            exclusion = recipe.get("parameters", {}).get("not_applicable")
            receipt(value, row, round_record, plan_sha256, recipe["assertions"], exclusion=exclusion)
            if timestamp(value["ended"]) > cutoff_time:
                cases.append(CaseResult(row["key"], "MISSING", "no-receipt"))
                continue
            references = value["evidence"] + [step["log"] for step in value["steps"] if step["log"] is not None]
            if any(path not in bundle.files for path in references):
                raise ValueError("receipt references unpublished evidence")
            check_images(recipe, value, bundle)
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
                if reason != "timeout" and not (round_record["schema"] == 3 and reason in {"assertion", "script-error"}):
                    reason = "cleanup"
            first = next((step["id"] for step in value["steps"] if step["status"] == "FAIL"), None)
            cases.append(CaseResult(row["key"], status, reason, receipt_sha256, first, value, detail=exclusion))
        except INVALID_EVIDENCE:
            cases.append(CaseResult(row["key"], "INVALID", "integrity", receipt_sha256))
    # Validate dependency claims after classifying every receipt, independent of order.
    dependencies = {row["key"]: row["requires"] for row in rows}
    reused = {case.key for case in cases if round_record["schema"] == 3 and case.status == "BLOCKED"
              and verified_in_place(case.observation, inventory["packages"], bundle.json)}
    resolved, pending = {}, list(cases)
    while pending:
        remaining = []
        for case in pending:
            required = dependencies[case.key]
            if any(key not in resolved for key in required):
                remaining.append(case)
                continue
            satisfied = all(resolved[key].status == "PASS" or (key in reused and case.key.split("/")[1] != "B06")
                            for key in required)
            if case.status in {"PASS", "FAIL"} and not satisfied:
                case = replace(case, status="INVALID", reason="integrity", observation=None)
            elif case.status == "BLOCKED" and case.reason == "dependency" and satisfied:
                case = replace(case, status="INVALID", reason="integrity", observation=None)
            resolved[case.key] = case
        if len(remaining) == len(pending):
            raise ValueError("unresolved frozen dependency graph")
        pending = remaining
    ordered = tuple(resolved[case.key] for case in cases)
    if round_record["schema"] == 3:
        ordered = tuple(qa_outcome(case) for case in ordered)
    return HostEvidence(host, inventory, ordered, bundle.manifest_sha256, product_revision=revision, reused=bool(reused))


def qa_outcome(case):
    if case.status in {"MISSING", "INVALID"}:
        reason = "RESULT_ABSENT" if case.status == "MISSING" else "RESULT_INTEGRITY_ERROR"
        return replace(case, status="ERROR", reason=reason)
    if case.reason == "script-error":
        return replace(case, status="ERROR")
    return case


def counts(cases, statuses=STATUSES):
    result = {"planned": len(cases), **{status: 0 for status in statuses}}
    for case in cases:
        result[case.status] += 1
    return result


def verdict(cases, unresolved=False):
    totals = counts(cases, set(STATUSES) | set(QA_STATUSES))
    if totals["FAIL"]:
        return "FAIL"
    if unresolved or not cases or any(totals[status] for status in ("INVALID", "MISSING", "BLOCKED", "NOT RUN", "RUNNING", "ERROR")):
        return "INCOMPLETE"
    return "PASS"
