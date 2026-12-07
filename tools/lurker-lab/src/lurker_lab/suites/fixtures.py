"""Freeze verified public payload bytes, including an unavailable input state."""

import hashlib
from http.client import HTTPException

from lurker_lab.common.downloads import fetch_pinned
from .catalog import BITCOIN
from .schema import digest, evidence_path, fields, integer, schema, text


def validate_lock(lock, files):
    fields(lock, "schema kind payloads")
    schema(lock["schema"])
    if lock["kind"] not in {"pilot", "qualification"} or not isinstance(lock["payloads"], dict):
        raise ValueError("invalid frozen fixture catalog")
    referenced = set()
    for name, record in lock["payloads"].items():
        evidence_path(name)
        if "/" in name:
            raise ValueError("fixture names must be a single filename")
        fields(record, "url bytes sha256 available path problem")
        text(record["url"])
        if not record["url"].startswith("https://"):
            raise ValueError("public fixtures require a pinned HTTPS source")
        integer(record["bytes"], 1)
        digest(record["sha256"])
        if type(record["available"]) is not bool:
            raise ValueError("fixture availability must be a boolean")
        if record["available"]:
            path = "fixtures/" + record["sha256"]
            if record["path"] != path or record["problem"] is not None or path not in files:
                raise ValueError("verified fixture is absent from the frozen input archive")
            data = files[path]
            if type(data) is not bytes or len(data) != record["bytes"] or hashlib.sha256(data).hexdigest() != record["sha256"]:
                raise ValueError("fixture bytes differ from the fixed length or digest")
            referenced.add(path)
        elif record["path"] is not None or record["problem"] != "pinned-input-unavailable":
            raise ValueError("unavailable fixture has an ambiguous state")
    if {name for name in files if name.startswith("fixtures/")} != referenced:
        raise ValueError("frozen archive contains an unplanned fixture payload")
    return lock


def pilot_fixtures(cache):
    source = BITCOIN
    lock = {"schema": 1, "kind": "pilot", "payloads": {}}
    payloads = {}
    record = {name: source[name] for name in ("url", "bytes", "sha256")}
    try:
        path = fetch_pinned(source, cache)
        data = path.read_bytes()
        if len(data) != source["bytes"] or hashlib.sha256(data).hexdigest() != source["sha256"]:
            raise ValueError("cached public fixture changed")
        relative = "fixtures/" + source["sha256"]
        record.update(available=True, path=relative, problem=None)
        payloads[relative] = data
    except (OSError, ValueError, HTTPException):
        record.update(available=False, path=None, problem="pinned-input-unavailable")
    lock["payloads"][source["name"]] = record
    validate_lock(lock, payloads)
    return lock, payloads
