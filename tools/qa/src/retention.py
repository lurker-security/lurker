"""A report revision may still be waiting for native workers."""

import json
from pathlib import Path
import re

from lurker_lab.common.packages import release_path
from lurker_lab.common.records import load_json, read_json, sha256_file
from lurker_lab.common.retention import archives, attempt, expire, remove_tree
from lurker_lab.common.transport.collection_lock import collection_lock
from .bundles import regular_bytes
from .reports.publication import revisions


def recovered(root, entry):
    """Require both records from the release of this host and this exact bundle."""
    folder = f"recovery/{entry['host']}"
    try:
        proof = load_json(regular_bytes(root, folder + "/proof.json"))
        released = load_json(regular_bytes(root, folder + "/released.json"))
    except (OSError, ValueError):
        return False
    expected = dict(schema=1, round=root.name, host=entry["host"], manifest_sha256=entry["manifest_sha256"])
    return (isinstance(proof, dict) and isinstance(released, dict)
            and all(proof.get(key) == value for key, value in expected.items())
            and isinstance(proof.get("transaction"), str) and re.fullmatch("[0-9a-f]{32}", proof["transaction"]) is not None
            and released.get("released") is True and released == proof | {"released": True})


def settled(root, revision, *, for_packages=False):
    snapshot = read_json(root / "reports" / str(revision) / "snapshot.json")
    plan = read_json(root / "round.json")
    if (plan["round"] != root.name or sorted(plan["hosts"]) != sorted(item["host"] for item in snapshot["inputs"])):
        return False
    if (snapshot["round"] != root.name or not snapshot["inputs"]
            or snapshot["plan_sha256"] != sha256_file(root / "round.json")):
        return False
    for entry in snapshot["inputs"]:
        name = entry["host"]
        launch = root / "launch" / name
        if (snapshot.get("interrupted") and entry["transfer"] == "pending" and entry["reason"] == "round-aborted"
                and not (launch / "launch-intent.json").exists()):
            if not (launch / "owner.json").exists() or read_json(launch / "state.json").get("lock_retained") is False:
                continue
        if entry["transfer"] == "blocked" and not (launch / "dispatch.json").exists():
            state = launch / "state.json"
            if not (launch / "owner.json").exists() or (state.exists() and read_json(state).get("lock_retained") is False):
                continue
        if entry["transfer"] != "verified" or not re.fullmatch("[0-9a-f]{64}", entry["manifest_sha256"]):
            return False
        host = read_json(root / "hosts" / name / entry["manifest_sha256"] / "host.json")
        if host["round"] != root.name or host["host"] != name or host["plan_sha256"] != snapshot["plan_sha256"]:
            return False
        if host["cleanup"] != "clean" or host["retained"]:
            if not for_packages or not recovered(root, entry):
                return False
    return True


def release_packages(root, site, revision=None):
    root = Path(root)
    if not (root / "packages.json").is_file():
        return
    if revision is None:
        published = revisions(root)
        if not published:
            return
        revision = published[-1]
    build = read_json(root / "inventory.json").get("build")
    if build and settled(root, revision, for_packages=True):
        if not site.roots["package_root"].is_dir():
            return
        release = release_path(site.roots["package_root"], build)
        (release / (".using-" + root.name)).unlink(missing_ok=True)


def remove_round(roots, host, identifier, token):
    job = Path(roots["test_root"]) / "rounds" / identifier
    if not job.exists():
        return
    request = json.loads((job / "request.json").read_text())
    if request["token"] != token or request["round"] != identifier or request["host"]["id"] != host:
        raise ValueError("round worker identity changed")
    results = Path(roots["result_root"]) / identifier
    if results.exists():
        receipt = json.loads((results / host / "bundle/host.json").read_text())
        if receipt["round"] != identifier or receipt["cleanup"] != "clean" or receipt["retained"]:
            raise ValueError("round cleanup incomplete")
        remove_tree(results)
    work = Path(roots["work_root"])
    for parent in (work, work / "qualification-transfers", work / "qualification-inputs"):
        remove_tree(parent / identifier)
    remove_tree(job)


def retire_round(site, root):
    with collection_lock(root / "launch"):
        if not settled(root, revisions(root)[-1]):
            return
        jobs = {}
        for name in read_json(root / "round.json")["hosts"]:
            path = root / "launch" / name / "request.json"
            if path.exists():
                request = read_json(path)
                if request["round"] != root.name or request["host"]["id"] != name:
                    raise ValueError("mismatched round request")
                jobs[name] = (request["identity"]["machine"], remove_round, root.name, request["token"])
        expire(site, jobs)
        release_packages(root, site, revisions(root)[-1])
        remove_tree(root)


def after_collection(root, site, revision):
    root = Path(root)
    release_packages(root, site, revision)
    if root.parent.name != "rounds" or not (root / "packages.json").is_file():
        return
    rounds = archives(root.parent, "round")
    if len(rounds) <= site.keep_test_rounds:
        return
    completed = []
    for directory in rounds:
        if not (directory / "packages.json").is_file():
            continue
        versions = revisions(directory)
        if versions and settled(directory, versions[-1]):
            completed.append(directory)
    for directory in completed[:-site.keep_test_rounds]:
        if directory != root and (not site.baseline_snapshot or not site.baseline_snapshot.is_relative_to(directory)):
            attempt(retire_round, site, directory)
