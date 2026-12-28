"""Keep the newest collected release sets. Never select an operator export or validation."""

import json
from pathlib import Path

from lurker_build.common.packages import release_path
from lurker_build.common.records import read_json, sha256_file
from lurker_build.common.retention import archives, attempt, expire, remove_tree
from lurker_build.common.transport.collection_lock import collection_lock
from .abort_recovery import collected_result


def remove_build(roots, host, operation, origin, drop_package, package, token, abort_cleanup=None):
    # Executed as the SSH login. A reused host has no job for this retry.
    job = Path(roots["build_root"]) / operation
    if operation == origin and job.exists():
        request = json.loads((job / "request.json").read_text())
        terminal = json.loads((job / "terminal.json").read_text())
        if terminal["lock_retained"] or terminal["retained"]:
            import hashlib
            if (not abort_cleanup or abort_cleanup != json.loads((job / "abort-cleanup.json").read_text())
                    or abort_cleanup["terminal_sha256"] != hashlib.sha256((job / "terminal.json").read_bytes()).hexdigest()):
                raise ValueError("Build worker still owns resources")
        if not token or request["token"] != token or terminal["operation"] != operation or terminal["host"] != host:
            raise ValueError("Build worker still owns resources or identity changed")
        checkout = Path(roots["source_root"]) / operation
        if checkout.exists():
            info = checkout.lstat()
            if (terminal.get("checkout_identity") != [info.st_dev, info.st_ino]
                    or (checkout / ".git/HEAD").read_text().strip() != request["product"]["commit"]):
                raise ValueError("checkout identity changed")
            remove_tree(checkout)
    release = Path(roots["package_root"]) / origin
    if drop_package and package and release.exists():
        if json.loads((release / "manifest.json").read_text())["packages"] != {host: package}:
            raise ValueError("published native package changed")
        remove_tree(release)
    if operation == origin and job.exists():
        remove_tree(Path(roots["work_root"]) / operation)
        remove_tree(job)


def collected(root, plan):
    if not (root / "results.json").is_file():
        return False
    results = read_json(root / "results.json")
    if results["operation"] != root.name or results["hosts"].keys() != plan["hosts"].keys():
        return False
    for name, result in results["hosts"].items():
        folder = root / "hosts" / name
        if result.get("lock_retained") or result.get("retained") or result.get("collection_error"):
            return False
        if (folder / "collected.json").is_file():
            if read_json(folder / "collected.json") != read_json(folder / "terminal.json"):
                return False
        else:
            progress = folder / "progress.json"
            state = read_json(progress) if progress.exists() else {"intent": False}
            if (result["status"] not in ("BLOCKED", "ERROR", "ABORTED") or (folder / "terminal.json").exists()
                    or state["intent"] or state.get("lock")):
                return False
    return True


def retire_set(site, root, plan, protected):
    with collection_lock(root):
        release = release_path(site.roots["package_root"], root.name)
        if not collected(root, plan) or any(release.glob(".using-*")):
            return
        jobs = {}
        packages = {}
        for name in plan["hosts"]:
            folder = root / "hosts" / name
            if not (folder / "collected.json").exists():
                continue
            item = collected_result(folder, read_json(folder / "collected.json"))
            origin = plan.get("reused", {}).get(name, plan)["operation"]
            release_path(release.parent, origin)
            if item["operation"] != origin or item["host"] != name or item["lock_retained"] or item["retained"]:
                raise ValueError("inconsistent Build receipt")
            if item["status"] == "PASS":
                packages[name] = item["package"]
            token = read_json(folder / "request.json")["token"] if origin == root.name else None
            drop = (name, origin) not in protected
            if token or drop:
                jobs[name] = (item["identity"]["machine"], remove_build, root.name, origin, drop,
                              item["package"], token, item.get("abort_cleanup"))
        if release.exists():
            manifest = read_json(release / "manifest.json")
            if manifest.get("build", root.name) != root.name or manifest["packages"] != packages:
                raise ValueError("coordinator release differs from collected packages")
        expire(site, jobs)
        remove_tree(release)
        remove_tree(root)


def prune_builds(site, current):
    packages = site.roots["package_root"]
    if not packages.is_dir():
        return
    with collection_lock(packages):
        plans, completed = {}, []
        for root in archives(site.roots["build_root"], "build"):
            path = root / "plan.json"
            if not path.is_file():
                continue
            if sha256_file(path) != read_json(root / "plan-sha256.json")["sha256"]:
                raise ValueError("Build plan changed")
            plan = read_json(path)
            if plan["operation"] != root.name or plan["controls"]:
                continue
            plans[root] = plan
            if plan["output"] == str(packages / root.name) and collected(root, plan):
                completed.append(root)
        # Only a retained release or an active retry can still need an older host package.
        expired = [root for root in completed[:-site.keep_builds]
                   if root != current and not any((packages / root.name).glob(".using-*"))]
        protected = {(name, plan.get("reused", {}).get(name, plan)["operation"])
                     for root, plan in plans.items() if root not in expired for name in plan["hosts"]}
        for root in expired:
            attempt(retire_set, site, root, plans[root], protected)
