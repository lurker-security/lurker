"""Publish numbered immutable reports and replay them without SSH or a model."""

from dataclasses import replace
import os
from pathlib import Path
import re
import shutil
import tempfile

from lurker_lab.common.records import atomic_bytes, json_bytes
from .baseline import compare_baseline, comparison_profiles
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import load_json, regular_bytes, tree_files, verify_bundle
from lurker_lab.suites.classification import classify_host, collection_error, pending_cases, preflight_block, unavailable
from lurker_lab.suites.collection import collection_lock
from lurker_lab.suites.frozen import verify_archive
from .product_packages import consolidate
from .rendering import render_views
from .report_data import report_data
from lurker_lab.suites.schema import PRODUCT_PRESENTATIONS, integer
from lurker_lab.suites.snapshots import results_record, snapshot_record, unstarted_exclusions


def evidence_for(root, frozen, snapshot):
    plan, plan_sha = frozen["plan"], frozen["plan_sha256"]
    snapshot_record(snapshot, plan, plan_sha)
    evidence, bundles = [], {}
    for item in snapshot["inputs"]:
        host = item["host"]
        if item["transfer"] == "verified":
            bundle = verify_bundle(Path(root) / "hosts" / host / item["manifest_sha256"],
                                   plan["round"], host, plan_sha, item["manifest_sha256"])
            bundles[host] = bundle
            assignment = load_json(frozen["files"]["packages.json"])[host] if plan["schema"] == 3 else None
            evidence.append(classify_host(plan, plan_sha, host, bundle, frozen["catalog"]["recipes"],
                                          snapshot["cutoff"], assignment=assignment))
        elif item["transfer"] == "pending":
            evidence.append(pending_cases(plan, host, item.get("current_key"), item["reason"]))
        elif item["transfer"] == "error":
            evidence.append(collection_error(plan, host, item["reason"]))
        elif item["transfer"] == "blocked":
            evidence.append(preflight_block(plan, host, item["reason"]))
        else:
            evidence.append(unavailable(plan, host, invalid=item["transfer"] == "invalid"))
    return evidence, bundles


def snapshot_files(root, frozen, snapshot):
    root = Path(root)
    evidence, bundles = evidence_for(root, frozen, snapshot)
    destination = root / "reports" / str(snapshot["revision"])
    contents = {"snapshot.json": json_bytes(snapshot)}
    if frozen["presentation"]["schema"] in PRODUCT_PRESENTATIONS:
        exclusions = unstarted_exclusions(frozen["plan"], snapshot, frozen["files"]["inventory.json"])
        if exclusions:
            evidence = [replace(item, cases=tuple(exclusions.get(c.key, c) for c in item.cases)) for item in evidence]
        accepted, results, files = consolidate(frozen, evidence, bundles, interrupted=snapshot.get("interrupted", False))
        contents.update({"report/" + name: data for name, data in files.items()})
        for scope, product in results.items():
            prefix = "" if scope == "round" else "hosts/" + scope + "/"
            # Keep the complete dispatch record for the archive reader.
            audit = results_record(frozen["plan"], frozen["plan_sha256"], snapshot, accepted, scope, exclusions=exclusions)
            contents[prefix + "results.json"] = json_bytes(audit)
            product.update(revision=snapshot["revision"], cutoff=snapshot["cutoff"],
                           report="report/" + prefix + "index.html")
        return contents, results
    results = {}
    previous = load_json(frozen["files"]["baseline.json"]) if "baseline.json" in frozen["files"] else None
    profiles = comparison_profiles(frozen) if previous is not None else None
    scopes = [snapshot["native_host"]] if "native_host" in snapshot else ["round", *frozen["plan"]["hosts"]]
    for scope in scopes:
        prefix = "" if scope == "round" else "hosts/" + scope + "/"
        result, context = report_data(frozen["plan"], frozen["plan_sha256"], snapshot, evidence, bundles,
                                      frozen["presentation"], destination / prefix, root, scope)
        context["comparison"] = compare_baseline(previous, frozen["plan"], profiles, result["cases"], scope)
        results[scope] = result
        contents[prefix + "results.json"] = json_bytes(result)
        for name, data in render_views(frozen["files"]["report.html.j2"], context).items():
            contents[prefix + name] = data
    return contents, results


def revisions(root):
    reports = Path(root) / "reports"
    if not reports.exists():
        return []
    return sorted(int(path.name) for path in reports.iterdir() if re.fullmatch(r"[1-9][0-9]*", path.name))


def publish_snapshot(root, inputs, cutoff, *, native_host=None, interrupted=False):
    root = Path(root)
    # Only a native snapshot owns a fresh, private destination. A child forked
    # during ingest can briefly hold its previous lock descriptor until exec.
    with collection_lock(root, wait=native_host is not None):
        frozen = verify_archive(root)
        existing = revisions(root)
        revision = existing[-1] + 1 if existing else 1
        snapshot = {"schema": 2 if frozen["plan"]["schema"] == 3 else 1, "round": frozen["plan"]["round"], "revision": revision,
                    "plan_sha256": frozen["plan_sha256"], "cutoff": cutoff, "inputs": inputs}
        if interrupted:
            snapshot["interrupted"] = True
        if native_host is not None:
            snapshot["native_host"] = native_host
        contents, results = snapshot_files(root, frozen, snapshot)
        parent = private_directory(root / "reports")
        destination = parent / str(revision)
        temporary = Path(tempfile.mkdtemp(prefix=".publish-", dir=parent))
        try:
            for name, data in contents.items():
                atomic_bytes(temporary / name, data)
            os.rename(temporary, destination)
            descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
        return results[native_host or "round"]


def replay_snapshot(root, revision=None, scope="round"):
    root = Path(root)
    frozen = verify_archive(root)
    if revision is None:
        existing = revisions(root)
        if not existing:
            raise ValueError("round has no published snapshot")
        revision = existing[-1]
    integer(revision, 1)
    directory = root / "reports" / str(revision)
    snapshot = load_json(regular_bytes(directory, "snapshot.json"))
    if snapshot["revision"] != revision:
        raise ValueError("report directory differs from its snapshot revision")
    contents, results = snapshot_files(root, frozen, snapshot)
    if tree_files(directory) != sorted(contents):
        raise ValueError("published report directory differs from its snapshot outputs")
    for name, expected in contents.items():
        if regular_bytes(directory, name) != expected:
            raise ValueError("offline replay differs from a published report: " + name)
    if scope not in results:
        raise ValueError("unknown report scope")
    return results[scope]
