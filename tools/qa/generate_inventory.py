"""Render the static QA inventory from QA descriptions and the executable catalog."""

from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import asdict
import json
from pathlib import Path
import sys

from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).resolve().parent
DEFAULT_OUTPUT = ROOT.parents[1] / "docs/qa/TEST_CASES.html"
sys.path.insert(0, str(ROOT.parent / "common/src"))

from lurker_lab.common.inventory import HOST_IDS, default_site_path, load_site
from lurker_lab.suites.campaigns.campaign_catalog import CAMPAIGNS
from lurker_lab.suites.planning.development_catalog import DEVELOPMENT_SUITES, development_catalog
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.planning.permissions import missing_permission
from lurker_lab.suites.planning.qa_catalog import SOURCE_IDS, assigned_catalog, qa_catalog
from lurker_lab.suites.planning.qualification_candidates import SELECTION_HOSTS
from lurker_lab.suites.planning.qualification_scope import PLATFORMS
from lurker_lab.suites.reports.report_scope import report_labels, report_scope


FILES = {
    "V": "STORAGE", "R": "REGRESSION", "S": "FRONTENDS", "E": "FILE_CRYPTO",
    "B": "PACKAGE_INSTALLATION", "L": "platforms/LINUX", "D": "platforms/LINUX",
    "F": "platforms/FREEBSD", "N": "platforms/NETBSD", "O": "platforms/OPENBSD",
    "Y": "platforms/DRAGONFLYBSD", "M": "platforms/MACOS",
}
FILTERS = {
    "selected": "Selected", "excluded": "Excluded", "build": "Build only", "alias": "Alias",
    "optional": "Optional USB", "planned": "Planned",
}


def variants(site, checks):
    hosts = {h.id: asdict(h) | {"devices": h.test_devices} for h in site.selected()}
    _, chosen = assigned_catalog(hosts, {})
    selected = {row["key"] for row in chosen}
    catalog, rows = qa_catalog(reboot_hosts=set(HOST_IDS) - {"macos"})
    available = {r["key"]: catalog["recipes"][r["recipe_sha256"]] for r in rows}
    scope = report_scope()
    if not selected <= available.keys() <= scope.keys():
        raise ValueError("the QA plan and published scope disagree")

    operations = {host: supported_operations(host) for host in HOST_IDS}
    names, recipes = defaultdict(list), {}
    for suite in sorted(DEVELOPMENT_SUITES):
        targets = sorted(SELECTION_HOSTS.get(suite, HOST_IDS))
        pilot, rows = development_catalog(targets, "0" * 64, operations, suite=suite)
        for row in rows:
            names[row["key"]].append(suite)
            recipes[row["key"]] = pilot["recipes"][row["recipe_sha256"]]

    for key, label in scope.items():
        host, case, *_ = key.split("/")
        recipe = available.get(key, recipes.get(key))
        status = label.lower().split()[0]
        category = status
        if key in selected:
            category, note = "selected", "Selected for package QA."
        elif key in available:
            reason = missing_permission(recipe, hosts[host])
            if not reason:
                raise ValueError("unexplained exclusion of " + key)
            category, note = "excluded", f"Requires {reason}."
        elif case in SOURCE_IDS:
            category, note = "build", "Runs separately from package QA."
        elif status == "registered":
            primary = {"L05": "V02", "Y01": "S03"}[case]
            category, note = "alias", f"Covered by {primary} in the full selection."
        elif status == "optional":
            note = "Planned USB case. Requires explicit permission and assigned media."
        else:
            note = "No executable case yet."
        if not recipe and status == "registered":
            raise ValueError("missing executable recipe for " + key)
        index, assertions = None, []
        if recipe:
            assertions = [[a["id"], a["comparison"], a["expected"]] for a in recipe["assertions"]]
            encoded = json.dumps(assertions, sort_keys=True, separators=(",", ":"))
            index = checks.setdefault(encoded, len(checks))
        yield dict(key=key, case=case, host=host, status=status, category=category,
                   recipe=recipe, index=index, count=len(assertions), note=note, suites=names[key])


def render(config=None):
    labels = report_labels()
    site = load_site(config or ROOT.parent / "conf/site.toml.example", package_qa=True)
    checks, groups, totals = {}, defaultdict(list), Counter()
    for row in variants(site, checks):
        groups[row["case"]].append(row)
        totals[row["category"]] += 1
    if groups.keys() != labels["procedures"].keys():
        raise ValueError("inventory and report procedures disagree")
    descriptions = json.loads((ROOT / "cases/inventory.json").read_text(encoding="utf-8"))
    if descriptions["actions"].keys() != groups.keys():
        raise ValueError("inventory procedures differ from the executable catalog")
    controls = descriptions["controls"]
    if controls.keys() != labels["Coordinator controls"].keys():
        raise ValueError("inventory controls differ from the report labels")
    template = Environment(loader=FileSystemLoader(ROOT / "templates"), autoescape=True, undefined=StrictUndefined,
                           keep_trailing_newline=True, trim_blocks=True, lstrip_blocks=True)
    return template.get_template("test-cases.html.j2").render(
        labels=labels, files=FILES, actions=descriptions["actions"], hosts=PLATFORMS, groups=groups,
        filters=FILTERS, totals=totals, custom=config is not None,
        controls=[[key, *row] for key, row in controls.items()],
        reuse=descriptions["reuse"], campaigns=descriptions["campaigns"],
        commands=CAMPAIGNS, checks=[json.loads(value) for value in checks],
    )


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="override tools/conf/site.toml for a private inventory")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="compare without writing")
    args = parser.parse_args()
    if args.output.resolve() == DEFAULT_OUTPUT:
        if args.config:
            parser.error("use a separate --output for a site inventory")
        data = render().encode()
    else:
        data = render(args.config or default_site_path()).encode()
    if args.check:
        if args.output.read_bytes() != data:
            parser.error("the inventory is out of date")
    else:
        args.output.write_bytes(data)


if __name__ == "__main__":
    main()
