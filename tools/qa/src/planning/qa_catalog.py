"""Freeze installed-product cases without any executable source or build stages."""

import hashlib

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from .catalog import key_for, qualification_catalog
from .permissions import missing_permission
from .exclusions import exclusions_by_case, match_exclusion
from .groups import SELECTIONS, matches_group
from .execution_order import execution_order
from .product_scope import DISABLED_GROUPS, DISABLED_SUITES, exclusion, verify_coverage
from lurker_lab.suites.schema import plan_row


def qa_recipe(recipe):
    if recipe["phase"] in {"source", "build"} or recipe["operation"] in {"package-install", "package-cycle"}:
        raise ValueError("source or build operation in package QA")
    if recipe["operation"] == "guest-reboot-policy":
        recipe = recipe | {"artifact_kind": "none"}
    if recipe["artifact_kind"] not in {"none", "package", "installed"}:
        raise ValueError("QA requires an installed product, package or policy case")
    return recipe


def pilot_catalog(hosts, suites, reboot_hosts):
    from .development_catalog import development_catalog
    from lurker_lab.suites.operations import supported_operations
    from .reboot_policy import apply_reboot_assignments

    if "all" in suites:
        raise ValueError("select all cases or named suites")
    registered = {name: supported_operations(name) for name in hosts}
    rows, recipes = {}, {}
    for suite in suites:
        if suite in DISABLED_SUITES:
            raise ValueError("unavailable QA suite: " + suite)
        catalog, selection = development_catalog(sorted(hosts), None, registered, suite=suite)
        for row in selection:
            if rows.setdefault(row["key"], row) != row:
                raise ValueError("conflicting pilot recipes for " + row["key"])
        recipes.update(catalog["recipes"])
    catalog, assigned = apply_reboot_assignments({"schema": 1, "kind": "qa", "recipes": recipes},
                                    list(rows.values()), reboot_hosts)
    return catalog, [row for row in assigned if row["key"] in rows]


def assigned_catalog(assignments, selection, exclusions=None, *, dispatch=True):
    """Apply the same frozen host permissions at planning and worker validation."""
    hosts = sorted(assignments)
    reboot = {name for name, host in assignments.items() if host.get("allow_reboot") is True and name != "macos"}
    if "campaign" in selection:
        from lurker_lab.suites.campaigns.campaign_catalog import campaign_catalog
        stress = {name for name, host in assignments.items() if host.get("allow_hardware_stress_tests") is True}
        return campaign_catalog(hosts, selection["campaign"], stress_hosts=stress)
    if any((key.split("/")[1] if "/" in key else key) in {"B05", "B06"} for key in selection.get("cases", ())):
        raise ValueError("Installation and restoration are automatic. Select a product case.")
    return qa_catalog(reboot_hosts=reboot, hosts=hosts, permissions=assignments, exclusions=exclusions,
                      dispatch=dispatch, **selection)


def additional_recipes(host):
    from lurker_lab.suites.interfaces.cli_contract import cli_contract_recipes
    from lurker_lab.suites.interfaces.cli_actions import cli_action_recipes

    from ..desktop.desktop_recipe import desktop_controls_recipe

    if host == "macos":
        yield desktop_controls_recipe(host)
    else:
        from ..desktop.desktop_controls import WORKFLOWS
        from ..desktop.desktop_shredder import WORKFLOW as shredder
        for workflow in (*WORKFLOWS, shredder):
            yield desktop_controls_recipe(host, workflow=workflow)
    from ..desktop.desktop_files import WORKFLOWS as files
    for workflow in files:
        yield desktop_controls_recipe(host, workflow=workflow)
    yield from cli_contract_recipes(host)
    yield from cli_action_recipes(host)


def qa_catalog(*, reboot_hosts, hosts=HOST_IDS, cases=(), suites=("all",), permissions=None,
               historical=False, exclusions=None, dispatch=False):
    """Resolve prerequisites from the complete inventory before narrowing a selection."""
    hosts = set(hosts)
    if not hosts or not hosts.issubset(HOST_IDS):
        raise ValueError("invalid QA host selection")
    groups = set(suites) & SELECTIONS
    if dispatch and set(suites) & DISABLED_GROUPS:
        raise ValueError("Desktop tests are disabled.")
    if groups and groups != set(suites):
        raise ValueError("Select product groups or a named pilot suite.")
    if tuple(suites) == ("all",) or groups:
        catalog, rows = qualification_catalog(reboot_hosts=reboot_hosts)
    else:
        catalog, rows = pilot_catalog(hosts, suites, reboot_hosts)
    originals = [catalog["recipes"][row["recipe_sha256"]] for row in rows
                 if row["host"] in hosts]
    if tuple(suites) == ("all",) or groups:
        originals.extend(recipe for host in sorted(hosts) for recipe in additional_recipes(host))
    rules = exclusions_by_case([] if exclusions is None else exclusions)
    unmatched = {(h, case, n) for (h, case), items in rules.items() if h in hosts for n in items}
    available = {}
    excluded = {}
    for original in originals:
        row = {field: original[field] for field in ("host", "key", "id")}
        if reason := exclusion(original, dispatch=dispatch):
            excluded[row["key"]] = excluded[row["id"]] = reason
            continue
        recipe = qa_recipe(original)
        if match := match_exclusion(row["key"], rules):
            number, reason = match
            unmatched.discard((row["host"], row["id"], number))
            parameters = recipe["parameters"] | {"not_applicable": reason}
            recipe = recipe | {"parameters": parameters}
        if permissions is not None:
            missing = missing_permission(recipe, permissions[row["host"]])
            if missing:
                excluded[row["key"]] = excluded[row["id"]] = "requires " + missing + " on the selected host"
                continue
        row = row | {"requires": recipe["requires"], "suite": recipe["suite"]}
        stamp = hashlib.sha256(json_bytes(recipe)).hexdigest()
        updated = row | {"recipe_sha256": stamp, "assertions": [item["id"] for item in recipe["assertions"]]}
        plan_row(updated)
        if row["key"] in available:
            raise ValueError("duplicate QA key")
        available[row["key"]] = updated, recipe

    if tuple(suites) == ("all",) or groups:
        if unmatched:
            host, case, _ = min(unmatched)
            raise ValueError(f"No applicable case matches the exclusion for {host}/{case}.")
        verify_coverage(available, hosts)
    choices = [key for key in available if not groups or matches_group(key, groups)]
    pending = []
    for case in cases:
        matches = [key for key in choices if case in (key, available[key][0]["id"])]
        if not matches and case in excluded:
            raise ValueError(f"unavailable QA selection: {case} ({excluded[case]})")
        if not matches:
            raise ValueError("unavailable QA selection: " + case)
        pending.extend(matches)
    if not cases:
        pending.extend(choices)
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
