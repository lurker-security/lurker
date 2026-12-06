"""Fetch pinned HTTPS inputs and extract regular-file SDK archives."""

import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tempfile
import urllib.parse
import urllib.request

from .records import sha256_file
from .source import private_directory


class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        if urllib.parse.urlsplit(url).scheme != "https":
            raise ValueError("download redirect must use HTTPS")
        return super().redirect_request(request, response, code, message, headers, url)


def https_bytes(url, *, limit=16 * 1024**2):
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("download must use HTTPS")
    with urllib.request.build_opener(HTTPSOnly()).open(url, timeout=60) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("download exceeds its size limit")
    return data


def fetch_pinned(record, cache):
    digest = record["sha256"]
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("invalid download digest")
    directory = private_directory(cache)
    destination = directory / digest
    if destination.exists() or destination.is_symlink():
        if destination.is_symlink() or not destination.is_file() or sha256_file(destination) != digest:
            raise ValueError("cached download digest mismatch")
        return destination
    url = record["url"]
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("download must use HTTPS")
    size = record.get("bytes", 512 * 1024**2)
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= 2 * 1024**3:
        raise ValueError("invalid download size")
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as output:
        temporary = Path(output.name)
        try:
            count, actual = 0, hashlib.sha256()
            with urllib.request.build_opener(HTTPSOnly()).open(url, timeout=60) as response:
                while chunk := response.read(1024**2):
                    count += len(chunk)
                    if count > size:
                        raise ValueError("download exceeds its size limit")
                    actual.update(chunk)
                    output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
            if actual.hexdigest() != digest or ("bytes" in record and count != size):
                raise ValueError("download digest or size mismatch")
            output.close()
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
    return destination


def extract_sdk(archive, destination, *, root="go"):
    """Require one top directory, regular files, no links and bounded expansion."""
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("SDK destination already exists")
    with tempfile.TemporaryDirectory(prefix=".sdk-", dir=destination.parent) as temporary:
        temporary = Path(temporary)
        with tarfile.open(archive, "r:gz") as source:
            seen, total = set(), 0
            for member in source:
                path = PurePosixPath(member.name)
                if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != root:
                    raise ValueError("unsafe SDK archive path")
                if member.name in seen or not (member.isfile() or member.isdir()):
                    raise ValueError("SDK archive contains a duplicate, link or special file")
                seen.add(member.name)
                total += member.size
                if total > 4 * 1024**3 or len(seen) > 200000:
                    raise ValueError("SDK archive expansion exceeds limits")
                target = temporary.joinpath(*path.parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with source.extractfile(member) as incoming, target.open("xb") as outgoing:
                        shutil.copyfileobj(incoming, outgoing)
                    target.chmod(0o755 if member.mode & 0o111 else 0o644)
        os.replace(temporary / root, destination)
