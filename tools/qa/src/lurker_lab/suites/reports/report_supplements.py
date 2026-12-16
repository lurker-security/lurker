"""Read standalone campaign and control results outside the native case totals."""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.bundles import load_json, regular_bytes, tree_files
from lurker_lab.suites.control_evidence import CONTROLS, observation
from lurker_lab.suites.schema import STATUSES, text


def recorded_status(value):
    status = text(value).upper()
    status = {"PASSED": "PASS", "FAILED": "FAIL"}.get(status, status)
    if status not in (*STATUSES, "PARTIAL", "SKIPPED", "ERROR", "NOT RUN"):
        raise ValueError("unknown standalone result status")
    return status


def read_supplements(output_roots, labels):
    """Each logical path identifies one observation. Preserve retries under new names."""
    checks = {key for group, entries in labels.items() if group not in ("families", "procedures")
              for key in entries}
    observations = {}
    for output in output_roots:
        directory = Path(output) / "supplemental"
        if not directory.exists() and not directory.is_symlink():
            continue
        for name in tree_files(directory):
            if not name.endswith(".json") or Path(name).name.startswith("."):
                continue
            parts = name.split("/")
            if len(parts) != 3 or parts[0] not in checks or parts[1] not in (*HOST_IDS, "coordinator"):
                raise ValueError(f"expected supplemental/CHECK/HOST/RUN.json, found {name}")
            raw = regular_bytes(directory, name)
            source = load_json(raw)
            if not isinstance(source, dict):
                raise ValueError(f"expected a standalone result object in {name}")
            if "format" in source and parts[0] in CONTROLS:
                if parts[1] != "coordinator":
                    raise ValueError("unexpected control host")
                source = observation(Path(output), parts[0], Path(name).stem, source)
            elif "format" in source and parts[:2] == ["signatures", "coordinator"]:
                from lurker_lab.suites.campaigns.signature_campaign import observation as signature_observation
                source = signature_observation(Path(output), Path(name).stem, source)
            elif "format" in source:
                raise ValueError("unsupported supplemental evidence format")
            else:
                source["report_scope"] = "Historical observation · " + text(source.get("report_scope", Path(name).stem))
            details = []
            for step in source.get("cases", source.get("steps", [])):
                if isinstance(step, dict) and "name" in step and "status" in step:
                    details.append({"name": text(step["name"]), "status": recorded_status(step["status"])})
            row = {"host": parts[1], "file": name, "sha256": sha256(raw).hexdigest(),
                   "status": recorded_status(source.get("status")), "details": details,
                   "scope": text(source.get("report_scope", Path(name).stem)),
                   "note": text(source["report_note"]) if "report_note" in source else None}
            if observations.setdefault(name, row) != row:
                raise ValueError(f"conflicting standalone results for {name}")
    grouped = defaultdict(list)
    for name, item in sorted(observations.items()):
        grouped[name.split("/")[0]].append(item)
    return dict(grouped)
