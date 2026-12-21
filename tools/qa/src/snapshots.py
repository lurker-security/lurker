"""Frozen snapshot identities and one aggregate for both report views."""

from hashlib import sha256

from lurker_lab.common.records import load_json
from .classification import COLLECTION_ERRORS, CaseResult, counts, verdict
from .receipts import choice
from .schema import QA_STATUSES, STATUSES, digest, fields, integer, schema, sequence, text, timestamp


def snapshot_record(value, round_record, plan_sha256):
    native = "native_host" in value
    extra = " native_host" if native else ""
    if "interrupted" in value:
        if value["interrupted"] is not True or native or round_record.get("schema") != 3:
            raise ValueError("Invalid interrupted round.")
        extra += " interrupted"
    fields(value, "schema round revision plan_sha256 cutoff inputs" + extra)
    if native and value["native_host"] not in round_record["hosts"]:
        raise ValueError("unknown native report host")
    if round_record.get("schema") == 3:
        if integer(value["schema"], 1) > 2:
            raise ValueError("unsupported QA snapshot schema")
    else:
        schema(value["schema"])
    integer(value["revision"], 1)
    if value["round"] != round_record["round"] or value["plan_sha256"] != plan_sha256:
        raise ValueError("snapshot differs from the frozen round")
    if timestamp(value["cutoff"]) < timestamp(round_record["created"]):
        raise ValueError("snapshot cutoff precedes the round")

    def input_record(item):
        running = value["schema"] == 2 and item.get("transfer") == "pending" and "current_key" in item
        fields(item, "host manifest_sha256 transfer reason" + (" current_key updated" if running else ""))
        if running:
            timestamp(item["updated"])
            if not any(row["host"] == item["host"] and row["key"] == item["current_key"] for row in round_record["plan"]):
                raise ValueError("running case is outside the assigned host plan")
        text(item["host"])
        text(item["reason"])
        if round_record.get("schema") == 3 and item["transfer"] in {"pending", "error"}:
            allowed = {"AWAITING_RECEIPT"}
            if value.get("interrupted") and not running:
                allowed.add("round-aborted")
            choice(item["reason"], COLLECTION_ERRORS if item["transfer"] == "error" else allowed)
            if item["manifest_sha256"] is not None:
                raise ValueError("unverified input cannot claim verified evidence")
            return
        if round_record.get("schema") == 3 and item["transfer"] == "blocked":
            if item["manifest_sha256"] is not None or not item["reason"].isprintable():
                raise ValueError("invalid preflight observation")
            return
        choice(item["transfer"], {"verified", "missing", "invalid"})
        if item["manifest_sha256"] is not None:
            digest(item["manifest_sha256"])
        if item["transfer"] == "verified" and item["manifest_sha256"] is None:
            raise ValueError("verified snapshot input lacks its manifest digest")
        if item["transfer"] == "missing" and item["manifest_sha256"] is not None:
            raise ValueError("missing input cannot identify a verified manifest")

    sequence(value["inputs"], input_record)
    if [item["host"] for item in value["inputs"]] != round_record["hosts"]:
        raise ValueError("snapshot does not identify every planned host once in order")
    return value


def unstarted_exclusions(plan, snapshot, inventory):
    """Only the frozen rules can supply an exclusion without a worker receipt."""
    from .planning.exclusions import exclusions_by_case, match_exclusion

    pending = {s["host"] for s in snapshot["inputs"] if s["transfer"] in {"pending", "blocked", "missing"}
               or (s["transfer"] == "error" and s["reason"] in {"SSH_UNREACHABLE", "DISPATCH_ERROR"})}
    if not pending or plan["schema"] != 3:
        return {}
    if sha256(inventory).hexdigest() != plan["inventory_sha256"]:
        raise ValueError("The exclusion inventory differs from the plan.")
    rules = exclusions_by_case(load_json(inventory).get("exclusions", []))
    if not rules:
        return {}
    return {row["key"]: CaseResult(row["key"], "NOT APPLICABLE", "configured", detail=match[1])
            for row in plan["plan"] if row["host"] in pending and (match := match_exclusion(row["key"], rules))}


def results_record(round_record, plan_sha256, snapshot, evidence, scope="round", *, exclusions=None):
    snapshot_record(snapshot, round_record, plan_sha256)
    if [item.host for item in evidence] != round_record["hosts"]:
        raise ValueError("classified inputs differ from the planned hosts")
    if scope != "round" and scope not in round_record["hosts"]:
        raise ValueError("unknown report scope")
    statuses = QA_STATUSES if round_record.get("schema") == 3 else STATUSES
    hosts, cases = [], []
    for item, source in zip(evidence, snapshot["inputs"]):
        expected = [row["key"] for row in round_record["plan"] if row["host"] == item.host]
        if [case.key for case in item.cases] != expected:
            raise ValueError("classified cases differ from the frozen selection")
        cases_to_check = item.cases
        if exclusions and source["transfer"] != "verified":
            if any(case != exclusions[case.key] for case in item.cases if case.key in exclusions):
                raise ValueError("Unstarted exclusion differs from the frozen rule.")
            cases_to_check = [case for case in item.cases if case.key not in exclusions]
        if source["transfer"] == "verified":
            if item.manifest_sha256 != source["manifest_sha256"]:
                raise ValueError("classified evidence differs from the snapshot manifest")
        elif source["transfer"] in {"pending", "error"}:
            status = "NOT RUN" if source["transfer"] == "pending" else "ERROR"
            if any(case.status != ("RUNNING" if case.key == source.get("current_key") else status)
                   or case.reason != source["reason"] or (case.detail is not None and case.status != "RUNNING")
                   or case.receipt_sha256 is not None or case.first_step is not None for case in cases_to_check):
                raise ValueError("published status differs from the collection record")
        elif source["transfer"] == "blocked":
            if any((case.status, case.reason, case.detail) != ("BLOCKED", "PREFLIGHT_BLOCKED", source["reason"])
                   or case.receipt_sha256 is not None or case.first_step is not None for case in cases_to_check):
                raise ValueError("published block differs from the preflight observation")
        else:
            expected_status = "MISSING" if source["transfer"] == "missing" else "INVALID"
            if round_record.get("schema") == 3:
                expected_status = "ERROR"
            if any(case.status != expected_status for case in cases_to_check):
                raise ValueError("unverified snapshot input contributed executed results")
        if scope != "round" and scope != item.host:
            continue
        unresolved = item.inventory is not None and item.inventory["cleanup"] in {"unknown", "retained"}
        hosts.append({"host": item.host, "verdict": verdict(item.cases, unresolved), "counts": counts(item.cases, statuses)})
        if snapshot["schema"] == 2:
            functional = item.cases
            if item.reused:
                # Keep both unexecuted lifecycle checks in the qualification verdict.
                functional = [case for case in item.cases if not (
                    case.status == "BLOCKED" and (case.key.split("/")[1], case.reason)
                    in {("B05", "setup"), ("B06", "dependency")})]
                hosts[-1]["installation"] = "verified-in-place"
            hosts[-1]["functional_verdict"] = verdict(functional, unresolved)
        cases.extend(item.cases)
    result = {"schema": snapshot["schema"], "round": round_record["round"], "scope": scope,
              "revision": snapshot["revision"], "plan_sha256": plan_sha256, "cutoff": snapshot["cutoff"],
              "verdict": verdict(cases, any(host["verdict"] == "INCOMPLETE" for host in hosts)),
              "counts": counts(cases, statuses), "hosts": hosts, "cases": [case.public() for case in cases]}
    if snapshot["schema"] == 2:
        by_key = {case["key"]: case for case in result["cases"]}
        reused = {h["host"] for h in hosts if h.get("installation") == "verified-in-place"}
        for row in round_record["plan"]:
            case = by_key.get(row["key"])
            if case and case["status"] == "RUNNING":
                source = next(item for item in snapshot["inputs"] if item["host"] == row["host"])
                case["detail"] = "Worker reported this case active at " + source["updated"]
            if not case or case["reason"] != "dependency":
                continue
            missing = [key + " (" + by_key[key]["status"] + ")" for key in row["requires"]
                       if by_key[key]["status"] != "PASS" and not (
                           row["host"] in reused and key.split("/")[1] == "B05" and row["id"] != "B06")]
            if missing:
                case["detail"] = "Requires " + ", ".join(missing)
        result["functional_verdict"] = next(status for status in ("FAIL", "INCOMPLETE", "PASS")
                                            if any(h["functional_verdict"] == status for h in hosts))
    if sum(result["counts"][name] for name in statuses) != result["counts"]["planned"]:
        raise ValueError("classified aggregate count mismatch")
    return result


def exit_code(verdict_value):
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[verdict_value]
