"""Render the static QA inventory from the public specifications and live planner."""

from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import asdict
import json
from pathlib import Path
import re
import sys

from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).resolve().parent
DOCS = ROOT.parents[1] / "DIRECTIVES/TEST_SUITES"
sys.path.insert(0, str(ROOT / "src"))

from lurker_lab.common.inventory import HOST_IDS, load_site
from lurker_lab.suites.campaign_catalog import CAMPAIGNS
from lurker_lab.suites.development_catalog import DEVELOPMENT_SUITES, development_catalog
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.permissions import missing_permission
from lurker_lab.suites.qa_catalog import SOURCE_IDS, assigned_catalog, qa_catalog
from lurker_lab.suites.qualification_candidates import SELECTION_HOSTS
from lurker_lab.suites.qualification_scope import PLATFORMS
from lurker_lab.suites.report_scope import report_labels, report_scope


FILES = {
    "V": "STORAGE", "R": "REGRESSION", "S": "FRONTENDS", "E": "FILE_CRYPTO",
    "B": "BUILD", "L": "platforms/LINUX", "D": "platforms/LINUX",
    "F": "platforms/FREEBSD", "N": "platforms/NETBSD", "O": "platforms/OPENBSD",
    "Y": "platforms/DRAGONFLYBSD", "M": "platforms/MACOS",
}
FILTERS = {
    "selected": "Selected", "excluded": "Excluded", "build": "Build only", "alias": "Alias",
    "pilot": "Pilot only", "optional": "Optional USB", "planned": "Planned",
}


def table_rows(name, *, until=None):
    text = (DOCS / name).read_text(encoding="utf-8")
    if until:
        text = text.split(until, 1)[0]
    for line in text.splitlines():
        if line.startswith("| ") and not line.startswith("| ---"):
            yield [re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", cell.strip().replace("`", ""))
                   for cell in line.strip().strip("|").split("|")]


def procedures():
    result = {}
    for family, filename in FILES.items():
        for cells in table_rows(filename + ".md"):
            if len(cells) == 3 and re.fullmatch(family + r"\d\d", cells[0]):
                case, action, expected = cells
                if family == "D":
                    action = "Use the distribution package on " + PLATFORMS[action] + "."
                result[case] = action, expected
    # V01 and V02 have separate sections. B05 in QA starts with the supplied package.
    result["V01"] = ("Create an encrypted disk vault. Write four files, exercise file operations, "
                     "close, reopen, append, close and reopen again.",
                     "Check the filesystem, access, five final file hashes and release of test resources.")
    result["V02"] = ("Create a directory vault on the selected backing filesystem. Write, close, "
                     "reopen, append, close and reopen again.",
                     "Verify mount identity, file operations and five final hashes. Close the vault and its fixture.")
    result["B05"] = ("Verify the supplied package. Install it if required or inspect the matching installation.",
                     "Check the digest, installation prefix, owners and installed files. Record the path taken.")
    return result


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
        elif status == "pilot":
            note = "Available separately through the named suite."
        elif status == "optional":
            note = "Planned USB case. Requires explicit permission and assigned media."
        else:
            note = "No executable case yet."
        if not recipe and status in ("registered", "pilot"):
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
    site = load_site(config or ROOT / "examples/site.toml", package_qa=True)
    checks, groups, totals = {}, defaultdict(list), Counter()
    for row in variants(site, checks):
        groups[row["case"]].append(row)
        totals[row["category"]] += 1
    if groups.keys() != labels["procedures"].keys():
        raise ValueError("inventory and report procedures disagree")
    controls = list(table_rows("CONTROL_TESTS.md", until="## Run the local controls"))
    campaigns = list(table_rows("CAMPAIGNS.md"))
    controls_by_id = {row[0]: row for row in controls if row[0] in labels["Coordinator controls"]}
    if controls_by_id.keys() != labels["Coordinator controls"].keys():
        raise ValueError("missing coordinator control")
    template = Environment(loader=FileSystemLoader(DOCS), autoescape=True, undefined=StrictUndefined,
                           keep_trailing_newline=True, trim_blocks=True, lstrip_blocks=True)
    return template.get_template("test-cases.html.j2").render(
        labels=labels, files=FILES, actions=procedures(), hosts=PLATFORMS, groups=groups,
        filters=FILTERS, totals=totals, custom=config is not None,
        controls=controls_by_id.values(),
        reuse=[row for row in controls if len(row) == 2 and row[0] != "Input or event"],
        campaigns=campaigns[1:next(i for i, row in enumerate(campaigns) if row[0] == "Host")],
        commands=CAMPAIGNS, checks=[json.loads(value) for value in checks],
    )


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="use the permissions of a private site")
    parser.add_argument("--output", type=Path, default=DOCS / "TEST_CASES.html")
    parser.add_argument("--check", action="store_true", help="compare without writing")
    args = parser.parse_args()
    if args.config and args.output.resolve() == DOCS / "TEST_CASES.html":
        parser.error("use a separate --output for a site inventory")
    data = render(args.config).encode()
    if args.check:
        if args.output.read_bytes() != data:
            parser.error("the inventory is out of date")
    else:
        args.output.write_bytes(data)


if __name__ == "__main__":
    main()
