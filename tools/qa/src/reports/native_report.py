"""Package native host views with an acyclic, independently replayable snapshot."""

from pathlib import Path

from lurker_lab.common.records import atomic_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import load_json, publish_manifest, verify_bundle
from lurker_lab.suites.classification import classify_host
from .product_packages import host_package
from lurker_lab.suites.collection import ingest
from lurker_lab.suites.frozen import freeze_archive, verify_archive
from .publication import publish_snapshot, replay_snapshot
from lurker_lab.suites.schema import PRODUCT_PRESENTATIONS, timestamp


def publish_host_report(archive, host, facts, destination, cutoff):
    frozen = verify_archive(archive)
    plan, plan_sha = frozen["plan"], frozen["plan_sha256"]
    if host not in plan["hosts"]:
        raise ValueError("native report host is outside the frozen round")
    base = verify_bundle(facts, plan["round"], host, plan_sha)
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("native report publication already exists")
    private_directory(destination)
    if frozen["presentation"]["schema"] in PRODUCT_PRESENTATIONS:
        item = classify_host(plan, plan_sha, host, base, frozen["catalog"]["recipes"],
                             max(cutoff, plan["created"], key=timestamp),
                             assignment=load_json(frozen["files"]["packages.json"])[host])
        result, files = host_package(frozen, item, base)
        for name in sorted(base.files):
            if name.startswith("report/"):
                raise ValueError("The case directory already contains a report")
            atomic_bytes(destination / name, base.read(name))
        for name, data in files.items():
            atomic_bytes(destination / "report" / name, data)
        published = publish_manifest(destination, plan["round"], host, plan_sha)
        return {"manifest_sha256": published.manifest_sha256, "results": result, "report": "report/index.html"}
    # The inner snapshot binds the closed case facts. The outer transport manifest
    # also covers its reports. Neither manifest contains its own digest indirectly.
    local = destination / "native" / plan["round"]
    native = freeze_archive(local, plan, {name: data for name, data in frozen["files"].items() if name != "round.json"})
    if native["plan_sha256"] != plan_sha:
        raise ValueError("native report changed the original round manifest bytes")
    accepted = ingest(local, plan, plan_sha, host, facts)
    if accepted["transfer"] != "verified" or accepted["manifest_sha256"] != base.manifest_sha256:
        raise ValueError("native case evidence did not enter its local snapshot")
    other = ("pending", "AWAITING_RECEIPT") if plan["schema"] == 3 else ("missing", "no-host")
    inputs = [accepted if name == host else {"host": name, "manifest_sha256": None, "transfer": other[0], "reason": other[1]}
              for name in plan["hosts"]]
    # The coordinator can create the round just ahead of the target clock.
    # The snapshot starts at the round boundary. The receipts keep their native times.
    publish_snapshot(local, inputs, max(cutoff, plan["created"], key=timestamp), native_host=host)
    results = replay_snapshot(local, scope=host)
    closed = verify_bundle(local / "hosts" / host / base.manifest_sha256, plan["round"], host, plan_sha, base.manifest_sha256)
    for name in sorted(closed.files):
        atomic_bytes(destination / name, closed.read(name))
    published = publish_manifest(destination, plan["round"], host, plan_sha)
    report = "native/" + plan["round"] + "/reports/1/hosts/" + host + "/index.html"
    if report not in published.files:
        raise ValueError("native transport bundle lacks its verified host report")
    return {"manifest_sha256": published.manifest_sha256, "results": results, "report": report}
