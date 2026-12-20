"""Fetch pinned HTTPS inputs and extract regular-file SDK archives."""

from datetime import timezone
from email.utils import parsedate_to_datetime
import hashlib
import os
from pathlib import Path, PurePosixPath
import random
import re
import shutil
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from .records import sha256_file
from .source import private_directory


DOWNLOAD_ATTEMPTS = 8
MAX_BACKOFF = 5 * 60
DOWNLOAD_TIMEOUT = 30 * 60


class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        if urllib.parse.urlsplit(url).scheme != "https":
            raise ValueError("download redirect must use HTTPS")
        return super().redirect_request(request, response, code, message, headers, url)


def https_bytes(url, *, limit=16 * 1024**2, headers=None):
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("download must use HTTPS")
    request = urllib.request.Request(url, headers=headers or {})
    with urllib.request.build_opener(HTTPSOnly()).open(request, timeout=60) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("download exceeds its size limit")
    return data


def retry_after_seconds(value):
    """Accept either HTTP delay seconds or a date. Ignore malformed hints."""
    if not value:
        return 0
    value = value.strip()
    if value.isascii() and value.isdecimal():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0, when.timestamp() - time.time())
    except (ValueError, TypeError, OverflowError, OSError):
        return 0


def open_download(url, deadline=None):
    """Spread simultaneous host retries over a bounded window after HTTP 429."""
    if deadline is None:
        deadline = time.monotonic() + DOWNLOAD_TIMEOUT
    opener = urllib.request.build_opener(HTTPSOnly())
    for attempt in range(DOWNLOAD_ATTEMPTS):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("download deadline expired")
        try:
            return opener.open(url, timeout=min(60, remaining))
        except urllib.error.HTTPError as error:
            error.close()
            if error.code != 429 or attempt + 1 == DOWNLOAD_ATTEMPTS:
                raise
            retry = retry_after_seconds((error.headers or {}).get("Retry-After"))
            # Keep room for jitter even when exponential backoff reaches its cap.
            backoff = min(10 * 3**attempt, MAX_BACKOFF)
            jitter = min(backoff / 2, 30)
            delay = max(retry, min(backoff, MAX_BACKOFF - jitter))
            remaining = deadline - time.monotonic()
            if delay >= remaining:
                raise
            window = min(jitter, max(0, MAX_BACKOFF - delay), (remaining - delay) / 2)
            time.sleep(delay + random.uniform(0, window))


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
            deadline = time.monotonic() + DOWNLOAD_TIMEOUT
            with open_download(url, deadline) as response:
                while True:
                    chunk = response.read1(1024**2)
                    if time.monotonic() >= deadline:
                        raise TimeoutError("download deadline expired")
                    if not chunk:
                        break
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


def extract_sdk(archive, destination, *, root="go", source_links=None, preserve_links=False):
    """Require one top directory, bounded expansion and only explicitly allowed links."""
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("SDK destination already exists")
    with tempfile.TemporaryDirectory(prefix=".sdk-", dir=destination.parent) as temporary:
        temporary = Path(temporary)
        links, observed_links = source_links or {}, {}
        with tarfile.open(archive, "r:gz") as source:
            seen, total = set(), 0
            for member in source:
                path = PurePosixPath(member.name)
                if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != root:
                    raise ValueError("unsafe SDK archive path")
                relative = str(PurePosixPath(*path.parts[1:]))
                allowed_link = member.issym() and relative in links and member.linkname == links[relative]
                if member.name in seen or not (member.isfile() or member.isdir() or allowed_link):
                    raise ValueError("SDK archive contains a duplicate, link or special file")
                seen.add(member.name)
                total += member.size
                if total > 4 * 1024**3 or len(seen) > 200000:
                    raise ValueError("SDK archive expansion exceeds limits")
                if allowed_link:
                    observed_links[relative] = member.linkname
                    continue
                target = temporary.joinpath(*path.parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with source.extractfile(member) as incoming, target.open("xb") as outgoing:
                        shutil.copyfileobj(incoming, outgoing)
                    target.chmod(0o755 if member.mode & 0o111 else 0o644)
        if observed_links != links:
            raise ValueError("source archive links differ from their fixed allowlist")
        for relative, link in observed_links.items():
            output = temporary / root / relative
            target = (output.parent / link).resolve()
            if not target.is_relative_to(temporary / root) or not target.is_file() or target.is_symlink():
                raise ValueError("source archive link has no regular in-tree target")
            output.parent.mkdir(parents=True, exist_ok=True)
            if preserve_links:
                output.symlink_to(link)
            else:
                shutil.copyfile(target, output)
                output.chmod(0o755 if target.stat().st_mode & 0o111 else 0o644)
        (temporary / root).chmod(0o700)
        os.replace(temporary / root, destination)


def verify_sdk(archive, destination, *, root="go", source_links=None):
    destination = Path(destination)
    if destination.is_symlink() or not destination.is_dir() or destination.stat().st_uid != os.getuid():
        raise ValueError("retained SDK must be a login-owned directory")
    expected, total = {}, 0
    links = dict(source_links or {})
    with tarfile.open(archive, "r:gz") as source:
        for member in source:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != root:
                raise ValueError("unsafe SDK archive path")
            if member.isdir():
                continue
            name = str(PurePosixPath(*path.parts[1:]))
            total += member.size
            if name in expected or total > 4 * 1024**3 or len(expected) >= 200000:
                raise ValueError("invalid SDK archive inventory")
            if member.issym() and links.pop(name, None) == member.linkname:
                expected[name] = {"symlink": member.linkname}
                continue
            if not member.isfile():
                raise ValueError("SDK archive contains a link or special file")
            with source.extractfile(member) as incoming:
                digest = hashlib.file_digest(incoming, "sha256").hexdigest()
            expected[name] = {"sha256": digest, "bytes": member.size, "mode": 0o755 if member.mode & 0o111 else 0o644}
    if links:
        raise ValueError("source archive links differ from their fixed allowlist")
    actual = {}
    for path in destination.rglob("*"):
        if path.is_symlink():
            actual[str(path.relative_to(destination))] = {"symlink": os.readlink(path)}
            continue
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("retained SDK contains a special file")
        actual[str(path.relative_to(destination))] = {"sha256": sha256_file(path), "bytes": path.stat().st_size,
                                                     "mode": path.stat().st_mode & 0o777}
    if not expected or actual != expected:
        raise ValueError("retained SDK differs from its verified archive")
