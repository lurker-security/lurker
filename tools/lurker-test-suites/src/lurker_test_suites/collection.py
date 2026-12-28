"""Make a verified host report available while peers are still running."""

from lurker_lab.common.records import atomic_json, load_json
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import verify_bundle
from lurker_lab.suites.classification import classify_host
from lurker_lab.suites.reports.product_packages import checked_host_package
from lurker_lab.suites.schema import digest

from .history import summarize


def record_host(root, frozen, entry, cutoff):
    plan = frozen["plan"]
    host = entry["host"]
    if host not in plan["hosts"] or plan["round"] != root.name:
        raise ValueError("Unexpected host report.")
    folder = private_directory(root / "launch" / host)
    record = {
        "round": root.name,
        "host": host,
        "transfer": entry["transfer"],
        "reason": entry["reason"],
    }
    if entry["transfer"] == "verified":
        stamp = digest(entry["manifest_sha256"])
        bundle = verify_bundle(root / "hosts" / host / stamp, root.name, host, frozen["plan_sha256"], stamp)
        evidence = classify_host(
            plan,
            frozen["plan_sha256"],
            host,
            bundle,
            frozen["catalog"]["recipes"],
            cutoff,
            assignment=load_json(frozen["files"]["packages.json"])[host],
        )
        checked, result, files = checked_host_package(frozen, evidence, bundle)
        if checked.inventory is None:
            raise ValueError("The host report does not match the evidence.")
        manifest = load_json(files["manifest.json"])
        cases, summary = summarize(
            result["hosts"][0],
            result["operations"] + result["cases"],
            {item["path"]: item["sha256"] for item in manifest["files"]},
            cutoff,
        )
        atomic_json(folder / "host-cases.json", cases)
        record.update(manifest=stamp, summary=summary)
    atomic_json(folder / "host-result.json", record)
