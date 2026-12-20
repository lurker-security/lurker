"""Compare cases against a previously verified report snapshot."""

from collections import Counter
import hashlib

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.schema import QA_STATUSES, STATUSES, case_key, digest, fields, integer, schema


def comparison_profiles(frozen):
    if frozen["plan"]["schema"] != 3:
        return load_json(frozen["files"]["profiles.json"])
    # Compare like targets across releases. The filename, SSH alias and product
    # revision can change without changing a case's runtime target.
    packages = load_json(frozen["files"]["packages.json"])
    return {"hosts": {host: {name: record.get(name) for name in ("os", "arch", "distribution")}
                      for host, record in packages.items()}}


def case_identities(plan, profiles):
    host_digests = {host: hashlib.sha256(json_bytes(profiles["hosts"][host])).hexdigest()
                    for host in plan["hosts"]}
    return {row["key"]: {"recipe": row["recipe_sha256"], "profile": host_digests[row["host"]]}
            for row in plan["plan"]}


def baseline_record(value):
    fields(value, "schema revision plan_sha256 fixtures cases")
    schema(value["schema"])
    integer(value["revision"], 1)
    digest(value["plan_sha256"])
    digest(value["fixtures"])
    if not isinstance(value["cases"], dict):
        raise ValueError("baseline cases must be a map")
    for key, row in value["cases"].items():
        case_key(key)
        fields(row, "recipe profile status")
        digest(row["recipe"])
        digest(row["profile"])
        if row["status"] not in (*STATUSES, *QA_STATUSES):
            raise ValueError("invalid baseline case status")
    return value


def freeze_baseline(path):
    from lurker_lab.suites.frozen import verify_archive
    from .publication import replay_snapshot

    path = path.resolve(strict=True)
    if path.name != "snapshot.json" or path.parent.parent.name != "reports":
        raise ValueError("baseline_snapshot must identify reports/REVISION/snapshot.json")
    revision = integer(int(path.parent.name), 1)
    if str(revision) != path.parent.name:
        raise ValueError("baseline snapshot directory differs from its canonical revision")
    root = path.parents[2]
    previous = replay_snapshot(root, revision)
    frozen = verify_archive(root)
    profiles = comparison_profiles(frozen)
    identities = case_identities(frozen["plan"], profiles)
    return baseline_record({
        "schema": 1, "revision": revision, "plan_sha256": frozen["plan_sha256"],
        "fixtures": frozen["plan"]["fixtures_sha256"],
        "cases": {row["key"]: identities[row["key"]] | {"status": row["status"]} for row in previous["cases"]},
    })


def compare_baseline(previous, plan, profiles, current, scope):
    if previous is None:
        return ["No comparable baseline"]
    baseline_record(previous)
    prior = {key: row for key, row in previous["cases"].items()
             if scope == "round" or key.split("/", 1)[0] == scope}
    identities = case_identities(plan, profiles)
    current = {row["key"]: row["status"] for row in current}
    transitions = Counter()
    incomparable = 0
    for key in prior.keys() & current.keys():
        before = prior[key]
        if (plan["fixtures_sha256"] != previous["fixtures"]
                or any(identities[key][field] != before[field] for field in ("recipe", "profile"))):
            incomparable += 1
            continue
        transition = (before["status"], current[key])
        label = {("PASS", "FAIL"): "Regression", ("FAIL", "PASS"): "Recovered"}.get(transition)
        transitions[label or " to ".join(transition)] += 1
    summary = [f"{label}: {count}" for label, count in sorted(transitions.items())] or ["No comparable baseline"]
    for label, count in (("Added", len(current.keys() - prior.keys())),
                         ("Removed", len(prior.keys() - current.keys())), ("Incomparable", incomparable)):
        if count:
            summary.append(f"{label}: {count}")
    return summary
