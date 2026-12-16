"""A report revision may still be waiting for native workers."""

from pathlib import Path

from lurker_lab.common.packages import release_path
from lurker_lab.common.records import read_json


def settled(root, revision):
    snapshot = read_json(root / "reports" / str(revision) / "snapshot.json")
    plan = read_json(root / "round.json")
    if (plan["round"] != root.name or sorted(plan["hosts"]) != sorted(item["host"] for item in snapshot["inputs"])):
        return False
    if snapshot["round"] != root.name or not snapshot["inputs"]:
        return False
    for entry in snapshot["inputs"]:
        name = entry["host"]
        if entry["transfer"] == "blocked" and not (root / "launch" / name / "owner.json").exists():
            continue
        if entry["transfer"] != "verified":
            return False
        host = read_json(root / "hosts" / name / entry["manifest_sha256"] / "host.json")
        if host["cleanup"] != "clean" or host["retained"]:
            return False
    return True


def release_packages(root, site, revision):
    root = Path(root)
    if not (root / "packages.json").is_file():
        return
    build = read_json(root / "inventory.json").get("build")
    if build and settled(root, revision):
        if not site.roots["package_root"].is_dir():
            return
        release = release_path(site.roots["package_root"], build)
        (release / (".using-" + root.name)).unlink(missing_ok=True)
