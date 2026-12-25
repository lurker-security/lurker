"""Check a portable report directory without access to the test archive or hosts."""

from collections import Counter
from hashlib import sha256

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import load_json
from ..bundles import regular_bytes, tree_files
from ..desktop.screenshots import check_image
from ..schema import QA_STATUSES
from .product_packages import manifest, prefix_links, verify_links


def read_report(files):
    if files.get("manifest.json") != manifest(files):
        raise ValueError("The report files differ from the manifest.")
    result = load_json(files["results.json"])
    counts = Counter(row["status"] for row in result["cases"])
    totals = {"planned": len(result["cases"]), **{key: counts[key] for key in QA_STATUSES}}
    # Earlier packages do not have a column for configured exclusions.
    if not counts["NOT APPLICABLE"] and "NOT APPLICABLE" not in result["counts"]:
        totals.pop("NOT APPLICABLE")
    if (result["schema"] != 1 or "index.html" not in files or counts.keys() - set(QA_STATUSES)
            or result["counts"] != totals or len({r["key"] for r in result["cases"]}) != totals["planned"]):
        raise ValueError("The report totals or case keys are invalid.")
    return result


def verified_report(root):
    """Return the report and its files from one verified read."""
    files = {name: regular_bytes(root, name) for name in tree_files(root)}
    result = read_report(files)
    verify_links(files)
    required = {"index.html", "manifest.json", "results.json"}
    names = [row["host"] for row in result["hosts"]]
    unified = result["scope"] == "round"
    if (not names or len(names) != len(set(names)) or set(names) - set(HOST_IDS)
            or not unified and names != [result["scope"]]):
        raise ValueError("The host list is invalid.")
    combined = {"hosts": [], "cases": [], "operations": []}
    for name in names:
        prefix = f"hosts/{name}/" if unified else ""
        local = {key[len(prefix):]: value for key, value in files.items() if key.startswith(prefix)}
        host = read_report(local) if unified else result
        if (host["scope"] != name or host["round"] != result["round"]
                or host["plan_sha256"] != result["plan_sha256"]):
            raise ValueError("The host report belongs to a different test plan.")
        if (len(host["hosts"]) != 1 or host["hosts"][0]["host"] != name
                or host["hosts"][0]["counts"] != host["counts"] or host["hosts"][0]["verdict"] != host["verdict"]):
            raise ValueError("The host summary differs from its results.")
        combined["hosts"].append(host["hosts"][0] | {"report": prefix + "index.html"})
        required.update(prefix + key for key in ("index.html", "manifest.json", "results.json"))
        for section in ("cases", "operations"):
            rows = host[section]
            if unified:
                combined[section].extend(prefix_links(row, prefix) for row in rows)
            for row in rows:
                if row["host"] != name or bool(row["log"]) != bool(row["data"]):
                    raise ValueError("The host case record is incomplete.")
                stem = sha256(row["key"].encode()).hexdigest()
                if row["log"]:
                    if (row["log"] != f"logs/{stem}.txt" or row["data"] != f"evidence/{stem}.json"
                            or not local[row["log"]].startswith((row["key"] + "\n").encode())):
                        raise ValueError("The log does not identify its case.")
                    record = load_json(local[row["data"]])
                    if any(record[key] != row[key] for key in ("key", "status", "images", "receipt_sha256")):
                        raise ValueError("The evidence differs from its case.")
                    required.update((prefix + row["log"], prefix + row["data"]))
                for image in row["images"]:
                    if not row["log"] or image["path"] != "screenshots/" + stem + "-" + image["label"] + ".png":
                        raise ValueError("The image does not identify its case.")
                    required.add(prefix + image["path"])
                    check_image(local[image["path"]])
    if unified and any(result[key] != rows for key, rows in combined.items()):
        raise ValueError("The consolidated results differ from the host reports.")
    if set(files) != required:
        raise ValueError("The report has missing or unrelated files.")
    return result, files


def verify_package(root):
    result, files = verified_report(root)
    return {key: result[key] for key in ("round", "scope", "verdict", "counts")} | {"verified_files": len(files)}
