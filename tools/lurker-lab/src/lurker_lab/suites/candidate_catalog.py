"""Select product cases against one verified installation per target."""

import hashlib

from lurker_lab.common.records import json_bytes
from .development_catalog import development_catalog
from .qualification_candidates import qualification_candidates
from .reboot_policy import apply_reboot_assignments


def candidate_catalog(hosts, lockfile_sha256, registered, *, suites, cases, reboot_hosts):
    recipes, rows = {}, {}
    if "all" in suites:
        if tuple(suites) != ("all",):
            raise ValueError("select all product cases or named suites")
        catalog, selected = qualification_candidates(lockfile_sha256, registered)
        catalog, selected = apply_reboot_assignments(catalog, selected, reboot_hosts)
        selections = [(catalog, [row for row in selected if row["host"] in hosts])]
    else:
        selections = [development_catalog(hosts, lockfile_sha256, registered, suite=suite) for suite in suites]
    for catalog, selection in selections:
        for row in selection:
            previous = rows.setdefault(row["key"], row)
            if previous != row:
                raise ValueError("test selections disagree for " + row["key"])
            stamp = row["recipe_sha256"]
            recipes[stamp] = catalog["recipes"][stamp]
    install_keys = {key for key, row in rows.items() if row["id"] == "B05"}
    chosen = {key for key, row in rows.items() if recipes[row["recipe_sha256"]]["phase"] == "exercise"}
    if cases:
        matches = {name: {key for key in chosen if name in (key, rows[key]["id"])} for name in cases}
        if missing := sorted(name for name, keys in matches.items() if not keys):
            raise ValueError("requested cases are unavailable in these product selections: " + ", ".join(missing))
        chosen = set().union(*matches.values())
    queue = list(chosen)
    while queue:
        for prerequisite in rows[queue.pop()]["requires"]:
            if prerequisite not in chosen and prerequisite not in install_keys:
                if recipes[rows[prerequisite]["recipe_sha256"]]["phase"] != "exercise":
                    raise ValueError("product selection needs a build qualification case: " + prerequisite)
                queue.append(prerequisite)
                chosen.add(prerequisite)
    selected, resolved = [], {}
    for key in sorted(chosen):
        row = rows[key]
        requires = [dependency for dependency in row["requires"] if dependency not in install_keys]
        recipe = recipes[row["recipe_sha256"]] | {"requires": requires}
        stamp = hashlib.sha256(json_bytes(recipe)).hexdigest()
        resolved[stamp] = recipe
        selected.append(row | {"requires": requires, "recipe_sha256": stamp})
    if {row["host"] for row in selected} != set(hosts):
        raise ValueError("product selection must include at least one case for each requested host")
    return {"schema": 1, "kind": "candidate", "recipes": resolved}, selected
