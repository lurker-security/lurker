"""Receive reviewed browser file selections without accepting coordinator filesystem paths."""

import os
import re
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from lurker_lab.common.records import load_json
from lurker_lab.suites.build_files import check_name
from multipart import MultipartSegment, PushMultipartParser

from .center import check_revision

BODY_LIMIT = 4 * 1024 * 1024
FILE_LIMIT = 8 * 1024**3


def parts(events):
    for event in events:
        if event is None:
            return
        if isinstance(event, MultipartSegment):
            raise TypeError("Unexpected upload field.")
        yield event
    raise ValueError("Incomplete upload.")


def selection(events, site):
    first = next(events, None)
    if not isinstance(first, MultipartSegment) or first.name != "selection" or first.filename is not None:
        raise ValueError("Send the reviewed selection before the package files.")
    body = bytearray()
    for chunk in parts(events):
        if len(body) + len(chunk) > BODY_LIMIT:
            raise ValueError("Selection exceeds the request limit.")
        body.extend(chunk)
    data = load_json(body)
    if not isinstance(data, dict) or not isinstance(data.get("revision"), str):
        raise TypeError("Refresh and review the selection.")
    check_revision(site, data["revision"])
    files = data.pop("build_files", None)
    hosts = data.get("hosts")
    if not isinstance(hosts, list) or not isinstance(files, dict) or not files:
        raise ValueError("Select hosts and package files.")
    for host, spec in files.items():
        if host not in hosts or host not in site.hosts:
            raise ValueError("Upload only for selected hosts.")
        if not isinstance(spec, dict) or set(spec) != {"name", "bytes"}:
            raise ValueError("Specify a filename and byte count.")
        check_name(site.hosts[host].id, spec["name"])
        if type(spec["bytes"]) is not int or not 0 < spec["bytes"] <= FILE_LIMIT:
            raise ValueError("Choose a nonempty package no larger than 8 GiB.")
    return data, files


@contextmanager
def uploaded_run(center, stream, boundary, length):
    """Spool binary parts in private storage only for the lifetime of one request."""
    site = center.site()
    if not isinstance(boundary, str) or not re.fullmatch("[0-9a-zA-Z'()+_,./:=?-]{1,70}", boundary):
        raise ValueError("Invalid upload boundary.")
    if length > BODY_LIMIT + 8192 + len(site.hosts) * (FILE_LIMIT + 8192):
        raise ValueError("Upload exceeds the request limit.")
    parser = PushMultipartParser(
        boundary, length, max_segment_size=FILE_LIMIT, max_segment_count=len(site.hosts) + 1, strict=True
    )
    with (
        closing(parser.parse_blocking(stream.read)) as events,
        TemporaryDirectory(prefix=".upload-", dir=site.roots["test_root"]) as folder,
    ):
        data, files = selection(events, site)
        paths = {}
        for part in events:
            if not isinstance(part, MultipartSegment) or part.filename != "package":
                raise ValueError("Expected a package upload.")
            host = part.name
            if host not in files or host in paths:
                raise ValueError("Send exactly one file for each reviewed override.")
            spec = files[host]
            path = Path(folder) / host / spec["name"]
            path.parent.mkdir(mode=0o700)
            with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as output:
                for chunk in parts(events):
                    if output.tell() + len(chunk) > spec["bytes"]:
                        raise ValueError(f"Upload for {host} is larger than the selected file.")
                    output.write(chunk)
                if output.tell() != spec["bytes"]:
                    raise ValueError(f"Incomplete build file for {host}.")
            paths[host] = path
        if paths.keys() != files.keys():
            raise ValueError("One or more selected files are missing.")
        yield data, paths
