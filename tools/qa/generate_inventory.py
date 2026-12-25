"""Render the case inventory from the installed product plan."""

from argparse import ArgumentParser
from collections import Counter, defaultdict
import csv
from dataclasses import asdict
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sys

from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).resolve().parent
DEFAULT_OUTPUT = ROOT.parents[1] / "docs/qa/TEST_CASES.html"
EXAMPLE_CSV = ROOT.parent / "conf/test-selection.example.csv"
sys.path.insert(0, str(ROOT.parent / "common/src"))

from lurker_lab.common.inventory import HOST_IDS, default_site_path, load_site
from lurker_lab.common.records import atomic_bytes, json_bytes, load_json
from lurker_lab.suites.planning.catalog import DIMENSIONS
from lurker_lab.suites.planning.exclusions import load_exclusions
from lurker_lab.suites.planning.groups import GROUPS, OPERATIONS, case_group
from lurker_lab.suites.planning.product_scope import DISABLED_GROUPS
from lurker_lab.suites.planning.qa_catalog import assigned_catalog
from lurker_lab.suites.planning.qualification_scope import PLATFORMS
from lurker_lab.suites.planning.selection_csv import HEADER
from lurker_lab.suites.reports.report_scope import report_labels


SECTIONS = {"common": "All hosts", "shared": "Some hosts", "unique": "One host"}


def selected_cases(config):
    # Keep disabled groups for reference only in the public catalog.
    site = load_site(config or ROOT.parent / "conf/site.toml.example", package_qa=True)
    hosts = {h.id: asdict(h) | {"devices": h.test_devices} for h in site.selected()}
    catalog, rows = assigned_catalog(hosts, {}, load_exclusions(site), dispatch=config is not None)
    return {row["key"]: catalog["recipes"][row["recipe_sha256"]] for row in rows if row["id"] not in OPERATIONS}


def assignment_status(group, recipe):
    if group in DISABLED_GROUPS:
        return "disabled"
    return "excluded" if recipe["parameters"].get("not_applicable") else "eligible"


def inventory(cases):
    """Keep host-specific groups and ordered checks within each common case key."""
    routes = defaultdict(lambda: defaultdict(list))
    checks, totals, counts = {}, Counter(), Counter()
    for key, recipe in sorted(cases.items()):
        host, variant = key.split("/", 1)
        if host not in PLATFORMS or key != recipe["key"] or recipe["host"] != host:
            raise ValueError("The recipe and its host must match the case key.")
        steps = [[step["id"], step["comparison"], step["expected"]] for step in recipe["assertions"]]
        encoded = json.dumps(steps, sort_keys=True, separators=(",", ":"))
        index = checks.setdefault(encoded, len(checks))
        group = case_group(key)
        reason = recipe["parameters"].get("not_applicable", "")
        status = assignment_status(group, recipe)
        routes[variant][group, index, status, reason].append(host)
        counts[status] += 1
        totals[host] += 1

    sections = {name: [] for name in SECTIONS}
    for key, sets in routes.items():
        code, *values = key.split("/")
        parameters = dict(zip(DIMENSIONS, values, strict=True))
        hosts = sorted(host for group in sets.values() for host in group)
        name = "common" if len(hosts) == len(HOST_IDS) else "unique" if len(hosts) == 1 else "shared"
        entries = [dict(group=group, check=index, status=status, reason=reason, hosts=members)
                   for (group, index, status, reason), members in sorted(sets.items())]
        sections[name].append(dict(key=key, code=code, hosts=hosts, parameters=parameters, routes=entries))
    for name, rows in sections.items():
        rows.sort(key=lambda row: (row["hosts"] if name == "unique" else [], row["key"]))
    return sections, [json.loads(data) for data in checks], totals, counts


def render(config=None):
    labels = report_labels()["procedures"]
    descriptions = json.loads((ROOT / "cases/inventory.json").read_text(encoding="utf-8"))["actions"]
    cases = selected_cases(config)
    procedures = {r["id"] for r in cases.values()}
    if (set(descriptions) != set(labels) - OPERATIONS or not procedures <= set(descriptions)
            or (not config and procedures != set(descriptions))):
        raise ValueError("The inventory, report labels and product cases differ.")
    sections, checks, totals, counts = inventory(cases)
    template = Environment(loader=FileSystemLoader(ROOT / "templates"), autoescape=True, undefined=StrictUndefined,
                           keep_trailing_newline=True, trim_blocks=True, lstrip_blocks=True)
    return template.get_template("test-cases.html.j2").render(
        labels=labels, actions=descriptions, hosts=PLATFORMS, groups=GROUPS, sections=sections, titles=SECTIONS,
        totals=totals, counts=counts, procedures=len(procedures), custom=config is not None, checks=checks,
    )


def retryable(row):
    if row["status"] in {"BLOCKED", "NOT RUN"}:
        return True
    return (row["status"] == "ERROR" and not row.get("receipt_sha256")
            and row.get("reason") in {"DISPATCH_ERROR", "KERNEL_CHANGED"})


def remaining_keys(reports, current=None):
    """Start with the full report. Subtract terminal results from every pilot."""
    from lurker_lab.suites.reports.verify_package import verified_report

    pending = None
    packages = {}
    recipes = {}
    for path in reports:
        result, files = verified_report(path)
        expected = "qualification" if pending is None else "pilot"
        if result["scope"] != "round" or result["kind"] != expected:
            raise ValueError(f"Use the unified {expected} report for {path}.")
        revision = (result["suite_commit"], result["product_commit"])
        rows = {r["key"]: r["status"] for r in result["cases"]}
        if not revision[1] or "RUNNING" in rows.values():
            raise ValueError("Use finished reports for one product revision.")
        if pending is None:
            baseline = revision
            pending = set(rows)
        elif revision[1] != baseline[1] or not pending.issuperset(rows):
            raise ValueError("The pilot changed the product or includes a case outside the remaining selection.")
        for row in result["cases"]:
            key = row["key"]
            if revision == baseline and not retryable(row):
                continue
            stamp = load_json(files[row["data"]])["recipe_sha256"] if row.get("data") else None
            if revision != baseline and (not stamp or recipes.get(key) != stamp):
                raise ValueError(f"The pilot does not prove the same recipe for {key}.")
            if stamp and recipes.setdefault(key, stamp) != stamp:
                raise ValueError(f"The recipe changed for {key}.")
        for row in result["operations"]:
            if row["id"] == "B05":
                checksum = load_json(files[row["data"]])["artifact_sha256"] if row["data"] else None
                if revision != baseline and (not checksum or packages.get(row["host"]) != checksum):
                    raise ValueError(f"The pilot does not prove the same package on {row['host']}.")
                if checksum and packages.setdefault(row["host"], checksum) != checksum:
                    raise ValueError(f"The package changed on {row['host']}.")
        pending.difference_update(row["key"] for row in result["cases"] if not retryable(row))
        del files
    if current is not None:
        for key in pending & recipes.keys():
            if key not in current or sha256(json_bytes(current[key])).hexdigest() != recipes[key]:
                raise ValueError(f"The current recipe changed for {key}.")
    return pending


def selection_csv(config=None, failed_from=None, remaining_from=None):
    """Use the same variant keys and assignment status as the HTML catalog."""
    cases = selected_cases(config)
    selected = remaining_keys(remaining_from, cases) if remaining_from else None
    if failed_from is not None:
        from lurker_lab.suites.reports.verify_package import verified_report

        results, _ = verified_report(failed_from)
        selected = {row["key"] for row in results["cases"] if row["status"] == "FAIL"}
    variants = defaultdict(dict)
    for key, recipe in cases.items():
        host, code, variant = key.split("/", 2)
        mark = assignment_status(case_group(key), recipe)
        if mark == "eligible":
            mark = "X" if selected is None or key in selected else ""
            if selected is not None:
                selected.discard(key)
        variants[code, variant][host] = mark
    if selected:
        raise ValueError(f"Selected case is no longer eligible. Check {min(selected)}.")
    labels = report_labels()["procedures"]
    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=HEADER, restval="-", lineterminator="\n")
    writer.writeheader()
    for (code, variant), cells in sorted(variants.items()):
        writer.writerow(dict(case=code, variant=variant, description=labels[code], **cells))
    return output.getvalue()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="override tools/conf/site.toml for a private inventory")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--csv", action="store_true", help="write the selection matrix")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--remaining-from", type=Path, action="append", metavar="REPORT",
                        help="mark pending cases and unverified dispatch or kernel changes in report order")
    source.add_argument("--failed-from", type=Path, metavar="REPORT", help="mark failed cases in a verified report")
    parser.add_argument("--check", action="store_true", help="compare without writing")
    args = parser.parse_args()
    output = args.output or (EXAMPLE_CSV if args.csv else DEFAULT_OUTPUT)
    reports = args.failed_from or args.remaining_from
    if reports and not args.csv:
        parser.error("use --csv to select cases from reports")
    if output.resolve() == EXAMPLE_CSV and (not args.csv or args.config or reports):
        parser.error("use a separate --output for a private selection")
    if args.csv:
        if output.resolve() == DEFAULT_OUTPUT:
            parser.error("use a separate --output for the CSV")
        data = selection_csv(args.config, args.failed_from, args.remaining_from).encode()
    elif output.resolve() == DEFAULT_OUTPUT:
        if args.config:
            parser.error("use a separate --output for a site inventory")
        data = render().encode()
    else:
        data = render(args.config or default_site_path()).encode()
    if args.check:
        if output.read_bytes() != data:
            parser.error("the inventory is out of date")
    elif args.csv:
        atomic_bytes(output, data)
    else:
        output.write_bytes(data)


if __name__ == "__main__":
    main()
