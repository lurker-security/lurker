"""Store authenticated inputs by digest and refuse changed terminal case facts."""

from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import stat
import tempfile
import uuid

from lurker_lab.common.records import atomic_bytes, atomic_json, read_json, sync_directory
from lurker_lab.common.source import private_directory
from .bundles import regular_bytes, tree_files, verify_bundle
from .classification import INVALID_EVIDENCE, case_path
from .receipts import host_record
from .schema import digest, fields, slug, timestamp


@contextmanager
def collection_lock(root, *, wait=False):
    root = private_directory(root)
    descriptor = os.open(root / ".collector.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("unsafe coordinator collection lock")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("another coordinator holds the collection lock") from error
        yield
    finally:
        os.close(descriptor)


def store_bundle(root, host, bundle, round_record, plan_sha256):
    parent = private_directory(Path(root) / "hosts" / slug(host))
    destination = parent / bundle.manifest_sha256
    if destination.exists():
        return verify_bundle(destination, round_record["round"], host, plan_sha256, bundle.manifest_sha256)
    temporary = Path(tempfile.mkdtemp(prefix=".collect-", dir=parent))
    try:
        directories = {temporary}
        for name in bundle.files:
            atomic_bytes(temporary / name, bundle.read(name), sync_parent=False)
            directories.update(temporary / directory for directory in Path(name).parents)
        manifest = regular_bytes(bundle.root, "manifest.json")
        if hashlib.sha256(manifest).hexdigest() != bundle.manifest_sha256:
            raise ValueError("manifest changed during collection")
        atomic_bytes(temporary / "manifest.json", manifest, sync_parent=False)
        verify_bundle(temporary, round_record["round"], host, plan_sha256, bundle.manifest_sha256)
        # The staged files are already durable. Sync each private directory before publication.
        for directory in sorted(directories, key=lambda path: (-len(path.parts), path)):
            sync_directory(directory)
        os.rename(temporary, destination)
        sync_directory(parent)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
    return verify_bundle(destination, round_record["round"], host, plan_sha256, bundle.manifest_sha256)


def unchanged(previous, candidate):
    old, new = previous.json("host.json"), candidate.json("host.json")
    stable = ("schema", "round", "host", "plan_sha256", "os", "release", "arch", "kernel", "login_uid",
              "started", "profile_sha256", "setup_sha256", "product_commit", "suite_commit")
    if any(old[name] != new[name] for name in stable):
        raise ValueError("a later host bundle changed its frozen native identity")
    if new["boot_ids"][:len(old["boot_ids"])] != old["boot_ids"]:
        raise ValueError("a later host bundle changed its observed boot history")
    if timestamp(new["ended"]) < timestamp(old["ended"]):
        raise ValueError("a later host bundle moved its observation time backwards")
    for kind in ("tools", "packages"):
        observed = {item["name"]: item for item in new[kind]}
        if any(observed.get(item["name"]) != item for item in old[kind]):
            raise ValueError("a later host bundle replaced an observed native artifact")
    for name, item in previous.files.items():
        if name.startswith(("cases/", "logs/", "evidence/")):
            if candidate.files.get(name) != item:
                raise ValueError("a later host bundle changed terminal case evidence")


def ingest(root, round_record, plan_sha256, host, incoming):
    """Return one snapshot Input. Keep rejected bytes and all prior accepted bundles."""
    slug(host)
    if host not in round_record["hosts"]:
        raise ValueError("unplanned collection host")
    root = Path(root)
    with collection_lock(root):
        observed_digest = None
        try:
            candidate = verify_bundle(incoming, round_record["round"], host, plan_sha256)
            observed_digest = candidate.manifest_sha256
            candidate = store_bundle(root, host, candidate, round_record, plan_sha256)
            host_record(candidate.json("host.json"), round_record, host, plan_sha256)
            paths = {case_path(row["key"]) for row in round_record["plan"] if row["host"] == host}
            if any(name.startswith("cases/") and name not in paths for name in candidate.files):
                raise ValueError("host bundle contains an unplanned case key")
            state_path = root / "collection" / (host + ".json")
            if state_path.exists():
                state = read_json(state_path)
                fields(state, "host manifest_sha256 transfer reason")
                if state["host"] != host or state["transfer"] != "verified":
                    raise ValueError("invalid previous collection state")
                previous_digest = digest(state["manifest_sha256"])
                previous = verify_bundle(root / "hosts" / host / previous_digest, round_record["round"], host,
                                         plan_sha256, previous_digest)
                unchanged(previous, candidate)
            result = {"host": host, "manifest_sha256": observed_digest, "transfer": "verified", "reason": "ok"}
            atomic_json(state_path, result)
            return result
        except INVALID_EVIDENCE as error:
            event = private_directory(root / "quarantine" / host / uuid.uuid4().hex)
            record = {"host": host, "manifest_sha256": observed_digest, "incoming": str(incoming), "reason": str(error)}
            if observed_digest is None:
                try:
                    for name in tree_files(incoming):
                        atomic_bytes(event / "unverified" / name, regular_bytes(incoming, name))
                except INVALID_EVIDENCE as preservation_error:
                    record["preservation_error"] = str(preservation_error)
            atomic_json(event / "event.json", record)
            return {"host": host, "manifest_sha256": observed_digest, "transfer": "invalid", "reason": "integrity"}
