"""Separate Linux fault campaigns against one frozen installed package."""

import hashlib

from lurker_lab.common.records import json_bytes
from .catalog import LINUX, assertion, key_for
from .qa_catalog import qa_catalog
from .schema import plan_row


FAULTS = {"full-storage": ("create", "append"), "io-error": ("io-error",)}
BACKENDS = ("cryfs", "cryptomator", "gocryptfs")


def campaign_recipe(host, campaign, backend, fault):
    if host not in LINUX or backend not in BACKENDS or fault not in FAULTS.get(campaign, ()):
        raise ValueError("invalid Linux storage campaign")
    identifier = "C01" if campaign == "full-storage" else "C02"
    key = f"{host}/{identifier}/{backend}/none/none/directory/mixed/cli/passphrase/none/{fault}"
    return {"schema": 1, "key": key, "id": identifier, "host": host, "suite": "storage",
            "operation": campaign, "artifact_kind": "installed", "timeout_seconds": 2400,
            "requires": [key_for(host, "B05")], "fixture": "encrypted-directory",
            "privilege": "mixed", "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": {"backend": backend, "fault": fault},
            "assertions": [assertion(name) for name in (
                "installed-artifact-match", "storage-inventory-readable", "fault-observed",
                "commits-preserved", "installed-source-unchanged", "native-inventory-restored", "cleanup-complete")]}


def campaign_catalog(hosts, campaign):
    if len(hosts) != 1 or hosts[0] not in LINUX or campaign not in FAULTS:
        raise ValueError("select one Linux target and one storage campaign")
    catalog, rows = qa_catalog(reboot_hosts=set(), hosts=hosts, cases=["B06"])
    for backend in BACKENDS:
        for fault in FAULTS[campaign]:
            recipe = campaign_recipe(hosts[0], campaign, backend, fault)
            stamp = hashlib.sha256(json_bytes(recipe)).hexdigest()
            catalog["recipes"][stamp] = recipe
            row = {name: recipe[name] for name in ("key", "id", "host", "suite", "requires")}
            rows.append(plan_row(row | {"recipe_sha256": stamp,
                                        "assertions": [step["id"] for step in recipe["assertions"]]}))
    return catalog, sorted(rows, key=lambda row: row["key"])


def stage_campaign(inputs, directory, campaign):
    from .linux_folder_recovery import stage_scripts

    main = {"full-storage": "test-folder-fault.py", "io-error": "test-folder-io-error.py"}[campaign]
    return stage_scripts(inputs, directory, (main, "test-folder-backends.py", "test-linux-package.py"))
