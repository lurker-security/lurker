"""Freeze verified public payload bytes, including an unavailable input state."""

import hashlib
from http.client import HTTPException

from lurker_lab.common.downloads import fetch_pinned
from .catalog import BITCOIN
from .payload_spec import PAGE_SOURCE, generated_page, storage_sources
from .schema import digest, evidence_path, fields, integer, schema, text


def validate_lock(lock, files):
    fields(lock, "schema kind payloads")
    schema(lock["schema"])
    if lock["kind"] not in {"pilot", "qualification"} or not isinstance(lock["payloads"], dict):
        raise ValueError("invalid frozen fixture catalog")
    expected = storage_sources() if lock['kind'] == 'qualification' else None
    if expected is not None and lock['payloads'].keys() != expected.keys():
        raise ValueError('qualification fixture lock omits the fixed storage inputs')
    referenced = set()
    for name, record in lock["payloads"].items():
        evidence_path(name)
        if "/" in name:
            raise ValueError("fixture names must be a single filename")
        fields(record, "url bytes sha256 available path problem")
        if expected is not None and any(record[key] != expected[name][key] for key in ('url','bytes','sha256')):
            raise ValueError('qualification fixture differs from its predefined identity')
        text(record["url"])
        generated = expected is not None and name == 'page.txt' and record['url'] == PAGE_SOURCE
        if not record["url"].startswith("https://") and not generated:
            raise ValueError("public fixtures require a pinned HTTPS source")
        integer(record["bytes"], 1)
        digest(record["sha256"])
        if type(record["available"]) is not bool:
            raise ValueError("fixture availability must be a boolean")
        if generated and not record['available']:
            raise ValueError('generated storage page cannot be unavailable')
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


def qualification_fixtures(cache):
    """Resolve each pinned storage input independently before native dispatch."""
    lock = {'schema':1, 'kind':'qualification', 'payloads':{}}
    payloads = {}
    for name,source in storage_sources().items():
        record = {key:source[key] for key in ('url','bytes','sha256')}
        try:
            data = generated_page() if name == 'page.txt' else fetch_pinned(source, cache).read_bytes()
            if len(data) != source['bytes'] or hashlib.sha256(data).hexdigest() != source['sha256']:
                raise ValueError('cached storage input changed')
            relative = 'fixtures/'+source['sha256']
            record.update(available=True, path=relative, problem=None)
            payloads[relative] = data
        except (OSError, ValueError, HTTPException):
            if name == 'page.txt':
                raise
            record.update(available=False, path=None, problem='pinned-input-unavailable')
        lock['payloads'][name] = record
    validate_lock(lock, payloads)
    return lock, payloads
