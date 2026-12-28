"""Create self-contained reports from verified product receipts."""

from dataclasses import replace
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import PurePosixPath

from lurker_lab.common.records import json_bytes
from ..classification import counts, unavailable, verdict
from ..planning.groups import GROUPS
from ..schema import QA_STATUSES, evidence_path
from .evidence import case_files
from .rendering import render


class Links(HTMLParser):
    """Check local links, including targets in a nested host report."""

    def __init__(self, data):
        super().__init__()
        self.ids = set()
        self.targets = []
        self.feed(data.decode())
        self.close()

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key == "id":
                if not value or value in self.ids:
                    raise ValueError("Duplicate report anchor")
                self.ids.add(value)
            if key in {"href", "src"}:
                if not value:
                    raise ValueError("Missing report link")
                self.targets.append(value)


def verify_links(files):
    documents = {name: Links(data) for name, data in files.items() if name.endswith(".html")}
    for name, document in documents.items():
        for value in document.targets:
            relative, separator, anchor = value.partition("#")
            target = str(PurePosixPath(name).parent / evidence_path(relative)) if relative else name
            if (target not in files or separator and
                    (target not in documents or anchor not in documents[target].ids)):
                raise ValueError("Broken report link " + value)


def identity(frozen, scope):
    plan = frozen["plan"]
    return dict(schema=1, scope=scope, round=plan["round"], kind=frozen["presentation"]["kind"],
                suite_commit=plan["suite_commit"], product_commit=frozen["presentation"]["product_commit"],
                plan_sha256=frozen["plan_sha256"], created=plan["created"])


def manifest(files):
    members = [{"path": evidence_path(path), "bytes": len(data), "sha256": sha256(data).hexdigest()}
               for path, data in sorted(files.items()) if path != "manifest.json"]
    return json_bytes(dict(schema=1, files=members))


def package(frozen, result, files):
    groups = []
    for key, label in GROUPS.items():
        rows = [r for r in result["cases"] if r["group"] == key]
        if rows:
            groups.append(dict(key=key, label=label, cases=rows))
    issues = [r for r in result["cases"] + result["operations"] if r["status"] in ("FAIL", "ERROR")]
    limits = frozen["presentation"]["limits"]
    if result.get("interrupted") or any(row["reason"] == "round-aborted" for row in result["cases"] + result["operations"]):
        result["interrupted"] = True
        limits = [f"Partial report. The operator stopped round {result['round']}.", *limits]
    context = dict(result=result, groups=groups, issues=issues, limits=limits)
    files["index.html"] = render(frozen["files"]["report.html.j2"], context, "summary")
    files["results.json"] = json_bytes(result)
    files["manifest.json"] = manifest(files)
    verify_links(files)
    return files


def host_package(frozen, item, bundle):
    """Derive every byte on the host and again after collection."""
    host = item.host
    presentation = frozen["presentation"]
    platform = presentation["platforms"][host]
    planned = {row["key"] for row in frozen["plan"]["plan"] if row["host"] == host}
    cases, operations, files, product = [], [], {}, []
    for case in item.cases:
        if case.key not in planned:
            raise ValueError("The result is outside the host plan.")
        row = case_files(case, bundle, files, presentation_version=presentation["schema"])
        row.update(host=host, platform=platform, title=presentation["labels"][row["id"]], detail=case.detail)
        if row["group"] == "operations":
            operations.append(row)
        else:
            product.append(case)
            cases.append(row)
    inventory = item.inventory or {}
    cleanup = inventory.get("cleanup", "unknown")
    unresolved = cleanup != "clean" or any(r["status"] != "PASS" for r in operations)
    status = verdict(product, unresolved)
    summary = dict(host=host, platform=platform, counts=counts(product, QA_STATUSES), verdict=status, cleanup=cleanup,
                   os=inventory.get("os"), release=inventory.get("release"), arch=inventory.get("arch"),
                   started=inventory.get("started"), ended=inventory.get("ended"),
                   received=item.inventory is not None, product_commit=item.product_revision,
                   matrix=presentation["matrix"][host])
    # Older workers sealed their reports before the exclusion column existed.
    if not summary["counts"]["NOT APPLICABLE"] and b"NOT APPLICABLE" not in frozen["files"]["report.html.j2"]:
        summary["counts"].pop("NOT APPLICABLE")
    result = identity(frozen, host) | dict(counts=summary["counts"], verdict=status, hosts=[summary],
                                           cases=cases, operations=operations)
    return result, package(frozen, result, files)


def prefix_links(row, prefix):
    return row | {**{k: prefix + row[k] if row[k] else None for k in ("log", "data")},
                  "images": [image | {"path": prefix + image["path"]} for image in row["images"]],
                  "report": prefix + "index.html#" + row["anchor"]}


def checked_host_package(frozen, item, bundle):
    """Validate the worker's complete host report against regenerated case evidence."""
    host = item.host
    result, local = host_package(frozen, item, bundle)
    if bundle is not None:
        expected = {"report/" + name for name in local}
        provided = {name for name in bundle.files if name.startswith("report/")}
        if expected != provided or any(bundle.read("report/" + name) != data for name, data in local.items()):
            item = replace(unavailable(frozen["plan"], host, invalid=True), manifest_sha256=item.manifest_sha256)
            result, local = host_package(frozen, item, None)
    return item, result, local


def consolidate(frozen, evidence, bundles, *, interrupted=False):
    """Preserve each verified host package. Report missing or changed evidence explicitly."""
    files, hosts, cases, operations, accepted, results = {}, [], [], [], [], {}
    if [e.host for e in evidence] != frozen["plan"]["hosts"]:
        raise ValueError("Report hosts differ from the plan")
    for item in evidence:
        host = item.host
        prefix = f"hosts/{host}/"
        bundle = bundles.get(host)
        item, result, local = checked_host_package(frozen, item, bundle)
        files.update({prefix + name: data for name, data in local.items()})
        accepted.append(item)
        results[host] = result
        hosts.append(result["hosts"][0] | {"report": prefix + "index.html"})
        cases.extend(prefix_links(row, prefix) for row in result["cases"])
        operations.extend(prefix_links(row, prefix) for row in result["operations"])
    totals = {name: sum(h["counts"].get(name, 0) for h in hosts) for name in ("planned", *QA_STATUSES)}
    status = next((s for s in ("FAIL", "INCOMPLETE") if any(h["verdict"] == s for h in hosts)), "PASS")
    result = identity(frozen, "round") | dict(counts=totals, verdict=status, hosts=hosts,
                                              cases=cases, operations=operations)
    if interrupted:
        result["interrupted"] = True
    results["round"] = result
    return accepted, results, package(frozen, result, files)
