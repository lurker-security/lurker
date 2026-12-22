"""Render the case inventory from the installed product plan."""

from argparse import ArgumentParser
from collections import Counter, defaultdict
import csv
from dataclasses import asdict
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
from lurker_lab.common.records import atomic_bytes, read_json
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


def selection_csv(config=None, failed_from=None):
    """Use the same variant keys and assignment status as the HTML catalog."""
    failed = None
    if failed_from is not None:
        from lurker_lab.suites.reports.verify_package import verify_package

        verify_package(failed_from)
        results = read_json(failed_from / "results.json")
        failed = {row["key"] for row in results["cases"] if row["status"] == "FAIL"}
    variants = defaultdict(dict)
    for key, recipe in selected_cases(config).items():
        host, code, variant = key.split("/", 2)
        mark = assignment_status(case_group(key), recipe)
        if mark == "eligible":
            mark = "X" if failed is None or key in failed else ""
            if failed is not None:
                failed.discard(key)
        variants[code, variant][host] = mark
    if failed:
        raise ValueError(f"Failed case is no longer eligible. Check {min(failed)}.")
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
    parser.add_argument("--failed-from", type=Path, metavar="REPORT", help="mark failed cases in a verified report")
    parser.add_argument("--check", action="store_true", help="compare without writing")
    args = parser.parse_args()
    output = args.output or (EXAMPLE_CSV if args.csv else DEFAULT_OUTPUT)
    if args.failed_from and not args.csv:
        parser.error("use --csv with --failed-from")
    if output.resolve() == EXAMPLE_CSV and (not args.csv or args.config or args.failed_from):
        parser.error("use a separate --output for a private selection")
    if args.csv:
        if output.resolve() == DEFAULT_OUTPUT:
            parser.error("use a separate --output for the CSV")
        data = selection_csv(args.config, args.failed_from).encode()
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
