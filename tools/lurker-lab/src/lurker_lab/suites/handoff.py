"""Freeze the latest local apply receipt without discarding optional capability blocks."""

import hashlib
from pathlib import Path

from lurker_lab.common.records import json_bytes, read_json
from .commands import BUILD_ENVIRONMENT
from .schema import digest, fields, schema


def validate_handoff(value, host_id, profile_sha256):
    fields(value, "schema host status receipt sha256 problem")
    schema(value["schema"])
    if value["host"] != host_id:
        raise ValueError("setup handoff belongs to a different host")
    if value["status"] == "unavailable":
        if (value["receipt"] is not None or value["sha256"] is not None
                or value["problem"] not in {"apply-receipt-unavailable", "apply-receipt-invalid"}):
            raise ValueError("unavailable setup handoff has an ambiguous state")
        return value
    if value["status"] != "available" or value["problem"] is not None:
        raise ValueError("invalid setup handoff state")
    receipt = value["receipt"]
    if not isinstance(receipt, dict) or digest(value["sha256"]) != hashlib.sha256(json_bytes(receipt)).hexdigest():
        raise ValueError("setup receipt digest differs from its frozen handoff")
    schema(receipt["schema"])
    if receipt.get("action") != "apply" or receipt.get("host_id") != host_id or receipt.get("identity", {}).get("host_id") != host_id:
        raise ValueError("setup handoff requires this host's apply receipt")
    if receipt.get("profile_sha256") != profile_sha256:
        raise ValueError("setup handoff uses a different host profile")
    if digest(receipt["dependency_lock_sha256"]) != hashlib.sha256(json_bytes(receipt["dependency_lock"])).hexdigest():
        raise ValueError("setup dependency lock changed before qualification")
    packages = receipt["dependency_lock"].get("packages")
    if (not isinstance(packages, dict) or any(not isinstance(name, str) or not name or
            (version is not None and (not isinstance(version, str) or not version)) for name, version in packages.items())):
        raise ValueError("setup dependency lock lacks its native package version map")
    if receipt.get("status") not in {"ready", "blocked"} or not isinstance(receipt.get("capabilities"), list):
        raise ValueError("setup handoff lacks measured capabilities")
    capabilities = receipt["capabilities"]
    if (any(not isinstance(row, dict) or row.get("status") not in {"ready", "blocked"} or not isinstance(row.get("id"), str) for row in capabilities)
            or len({row["id"] for row in capabilities}) != len(capabilities)):
        raise ValueError("setup capability identities are invalid or duplicated")
    environment = receipt.get("environment")
    if (not isinstance(environment, dict) or "PATH" not in environment or set(environment) - BUILD_ENVIRONMENT
            or any(not isinstance(value, str) or "\x00" in value for value in environment.values())):
        raise ValueError("setup handoff has an invalid build environment")
    tools = receipt.get("toolchains", {}).get("tools")
    if not isinstance(tools, dict) or not {"python", "git"}.issubset(tools):
        raise ValueError("setup handoff lacks its selected build tool paths")
    if any(not isinstance(path, str) or not Path(path).is_absolute() or "\x00" in path for path in tools.values()):
        raise ValueError("setup tool paths must be absolute strings")
    return value


def local_handoff(output_root, host_id, profile_sha256):
    candidates = sorted((Path(output_root) / "setup").glob("*/hosts/" + host_id + "/receipt.json"), reverse=True)
    for path in candidates:
        receipt = read_json(path)
        if receipt.get("action") != "apply":
            continue
        value = {"schema": 1, "host": host_id, "status": "available", "receipt": receipt,
                 "sha256": hashlib.sha256(json_bytes(receipt)).hexdigest(), "problem": None}
        # A newer invalid apply cannot silently fall back to older environment state.
        return validate_handoff(value, host_id, profile_sha256)
    return {"schema": 1, "host": host_id, "status": "unavailable", "receipt": None,
            "sha256": None, "problem": "apply-receipt-unavailable"}


def planned_handoff(output_root, host_id, profile_sha256):
    """Isolate an unusable latest apply receipt without accepting an older one."""
    try:
        return local_handoff(output_root, host_id, profile_sha256)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {"schema": 1, "host": host_id, "status": "unavailable", "receipt": None,
                "sha256": None, "problem": "apply-receipt-invalid"}
