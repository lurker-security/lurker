"""Freeze installed-product cases without any executable source or build stages."""

import hashlib

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from .catalog import key_for, qualification_catalog
from .execution_order import execution_order, with_file_prerequisite
from .schema import plan_row


SOURCE_IDS = {"B01", "B02", "B03", "B04", "R05", "Y03"}
CREATION_STEPS = {"source-clean", "native-package-exit", "native-package-valid"}


def qa_recipe(recipe):
    if recipe["id"] in SOURCE_IDS or recipe["phase"] in {"source", "build"}:
        raise ValueError("source or build operation in package QA")
    if recipe["id"] == "B05":
        if recipe["operation"] != "package-install":
            raise ValueError("invalid package installation operation")
        steps = [step for step in recipe["assertions"] if step["id"] not in CREATION_STEPS]
        recipe = recipe | {"requires": [], "parameters": {"name": "lurker"},
                           "assertions": steps, "timeout_seconds": 7200}
    if recipe["id"] in {"B05", "B06"}:
        recipe = recipe | {"suite": "platform"}
    if recipe["operation"] == "guest-reboot-policy":
        recipe = recipe | {"artifact_kind": "none"}
    if recipe["artifact_kind"] not in {"none", "package", "installed"}:
        raise ValueError("QA requires an installed product, package or policy case")
    return recipe


def pilot_catalog(hosts, suites, reboot_hosts):
    from .development_catalog import development_catalog
    from .operations import supported_operations
    from .reboot_policy import apply_reboot_assignments

    if "all" in suites:
        raise ValueError("select all cases or named suites")
    registered = {name: supported_operations(name) for name in hosts}
    rows, recipes = {}, {}
    for suite in suites:
        catalog, selection = development_catalog(sorted(hosts), "0" * 64, registered, suite=suite)
        for row in selection:
            if rows.setdefault(row["key"], row) != row:
                raise ValueError("conflicting pilot recipes for " + row["key"])
        recipes.update(catalog["recipes"])
    catalog, assigned = apply_reboot_assignments({"schema": 1, "kind": "qa", "recipes": recipes},
                                    list(rows.values()), reboot_hosts)
    return catalog, [row for row in assigned if row["key"] in rows]


def qa_catalog(*, reboot_hosts, hosts=HOST_IDS, cases=(), suites=("all",)):
    """Resolve prerequisites from the complete inventory before narrowing a selection."""
    hosts = set(hosts)
    if not hosts or not hosts.issubset(HOST_IDS):
        raise ValueError("invalid QA host selection")
    if tuple(suites) == ("all",):
        catalog, rows = qualification_catalog(reboot_hosts=reboot_hosts)
    else:
        catalog, rows = pilot_catalog(hosts, suites, reboot_hosts)
    available = {}
    for row in rows:
        if row["host"] not in hosts or row["id"] in SOURCE_IDS:
            continue
        recipe = qa_recipe(catalog["recipes"][row["recipe_sha256"]])
        row = with_file_prerequisite(row | {"requires": recipe["requires"], "suite": recipe["suite"]})
        recipe = recipe | {"requires": row["requires"]}
        stamp = hashlib.sha256(json_bytes(recipe)).hexdigest()
        updated = row | {"recipe_sha256": stamp, "assertions": [item["id"] for item in recipe["assertions"]]}
        plan_row(updated)
        if row["key"] in available:
            raise ValueError("duplicate QA key")
        available[row["key"]] = updated, recipe

    pending = []
    for case in cases:
        matches = [key for key, (row, _) in available.items() if case in (key, row["id"])]
        if not matches:
            raise ValueError("unavailable QA selection: " + case)
        pending.extend(matches)
    if not cases:
        pending.extend(available)
    selected = {}
    recipes = {}
    while pending:
        key = pending.pop()
        if key in selected:
            continue
        if key not in available:
            raise ValueError("missing QA dependency: " + key)
        row, recipe = available[key]
        selected[key] = row
        recipes[row["recipe_sha256"]] = recipe
        pending.extend(row["requires"])
        # B05 hands ownership of its installation transaction to B06.
        if row["id"] == "B05":
            pending.append(key_for(row["host"], "B06"))
    ordered = [selected[key] for key in sorted(selected)]
    for host in sorted(hosts):
        if not execution_order([row for row in ordered if row["host"] == host], recipes):
            raise ValueError("empty QA selection for " + host)
    return {"schema": 1, "kind": "qa", "recipes": recipes}, ordered
