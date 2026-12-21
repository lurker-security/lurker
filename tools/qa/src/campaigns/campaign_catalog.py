"""Select a separate campaign without changing ordinary qualification totals."""

import hashlib

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.planning.catalog import LINUX
from .conformance_campaign import DESCRIPTOR, conformance_recipe
from .power_campaign import power_recipe
from lurker_lab.suites.planning.qa_catalog import qa_catalog
from lurker_lab.suites.planning.product_scope import require_product_scope
from lurker_lab.suites.schema import plan_row
from lurker_lab.suites.storage.storage_campaign import BACKENDS, FAULTS, campaign_recipe


CAMPAIGNS = (*FAULTS, "signatures", DESCRIPTOR, "firefox", "power-loss", "cryptomator-fence")


def campaign_catalog(hosts, campaign, *, stress_hosts=()):
    if len(hosts) != 1:
        raise ValueError("select one campaign host")
    host = hosts[0]
    if host == "openbsd" and campaign == "signatures":
        from lurker_lab.suites.openbsd.openbsd_signature_campaign import signature_recipe
        catalog, rows = {"schema": 1, "kind": "qa", "recipes": {}}, []
        recipes = [signature_recipe()]
    elif host == "macos" and campaign == "cryptomator-fence":
        from lurker_lab.suites.macos.macos_fence_campaign import fence_recipe
        catalog, rows = qa_catalog(reboot_hosts=set(), hosts=hosts, cases=["B06"])
        recipes = [fence_recipe()]
    elif campaign == "power-loss":
        if host not in stress_hosts or host == "macos":
            raise ValueError("power loss requires allow_hardware_stress_tests on a disposable Linux or BSD target")
        recipes = [power_recipe(host)]
        catalog, rows = qa_catalog(reboot_hosts=set(), hosts=hosts, cases=["B06"])
    elif campaign in {DESCRIPTOR, "firefox"}:
        recipes = [conformance_recipe(host, campaign)]
        catalog, rows = qa_catalog(reboot_hosts=set(), hosts=hosts, cases=["B06"])
    elif host in LINUX and campaign in FAULTS:
        catalog, rows = qa_catalog(reboot_hosts=set(), hosts=hosts, cases=["B06"])
        recipes = [campaign_recipe(host, campaign, backend, fault)
                   for backend in BACKENDS for fault in FAULTS[campaign]]
    else:
        raise ValueError("campaign unavailable on selected host")
    for recipe in recipes:
        require_product_scope(recipe)
        stamp = hashlib.sha256(json_bytes(recipe)).hexdigest()
        catalog["recipes"][stamp] = recipe
        row = {name: recipe[name] for name in ("key", "id", "host", "suite", "requires")}
        rows.append(plan_row(row | {"recipe_sha256": stamp, "assertions": [step["id"] for step in recipe["assertions"]]}))
    return catalog, sorted(rows, key=lambda row: row["key"])
