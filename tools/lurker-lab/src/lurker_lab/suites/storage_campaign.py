"""Separate Linux fault campaigns against one frozen installed package."""

import errno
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
    from .campaign_assets import stage_scripts

    main = {"full-storage": "test-folder-fault.py", "io-error": "test-folder-io-error.py"}[campaign]
    return stage_scripts(inputs, directory, "linux-recovery", (main, "test-folder-backends.py", "test-linux-package.py"))


def verify_fault(report, parameters, commit, cli_sha):
    """Check the injection separately from reopen, data integrity and final close."""
    operations = ("open", "write", "fsync", "close")
    fault = parameters["fault"]
    if (not isinstance(report, dict) or report.get("schema") != 1 or report.get("source_commit") != commit
            or report.get("cli_sha256") != cli_sha or report.get("backend") != parameters["backend"]):
        raise ValueError("fault evidence does not identify the selected installed package")
    if fault == "io-error":
        event = report.get("fault", {})
        observed = (report.get("bytes") == 64 * 1024**2 and report.get("device_errno_observed") is True
                    and event.get("errno") == errno.EIO and event.get("operation") in operations)
        recovery = report.get("recovery", {})
        preserved = recovery.get("sqlite_integrity") == "ok"
        before = b"Committed before the device I/O error.\n"
        after = b"Committed after normal recovery.\n"
    else:
        observed = (report.get("installed_package") is True and report.get("fault") == fault
                    and 0 < report.get("capacity_bytes", 0) <= 16 * 1024**2
                    and report.get("fill_errno") == report.get("write_errno") == errno.ENOSPC
                    and report.get("write_error_operation") in operations)
        recovery = report
        before = b"committed-before-storage-fault\x00" * 256
        after = b"committed-after-releasing-space\x00" * 256
        preserved = (report.get("repair") is False and report.get("close_exit") == 0
                     and report.get("original_sha256") == hashlib.sha256(before).hexdigest()
                     and report.get("committed_baseline_preserved") is True
                     and report.get("resumed_commits_preserved") is True)
        if fault == "append":
            preserved = (preserved and report.get("append_prefix_after_reopen", {}).get("matches") is True
                         and (report.get("full_close_exit") == 0 or
                              (report.get("full_close_exit") and report.get("failure_evidence")
                               and "backend close failed" in report.get("full_close_diagnostic", ""))))
    return observed, bool(preserved and report.get("status") == "passed"
                          and recovery.get("committed_sha256") == hashlib.sha256(before).hexdigest()
                          and recovery.get("resumed_sha256") == hashlib.sha256(after).hexdigest())
