"""Publish complete host bundles and verify bytes before reading observations."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat

from lurker_lab.common.records import atomic_json, reject_constant, unique_object
from .schema import digest, evidence_path, fields, integer, schema, sequence


class EvidenceTimestampChanged(ValueError):
    """The held file's change time advanced during the read."""


def load_json(data):
    return json.loads(data.decode("utf-8", errors="strict"), object_pairs_hook=unique_object,
                      parse_constant=reject_constant)


def regular_bytes(root, name, sync=False):
    evidence_path(name)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parts = name.split("/")
        for component in parts[:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("evidence must be a regular file without links")
        data = stream.read()
        if sync:
            os.fsync(stream.fileno())
        after = os.fstat(stream.fileno())
    identity = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_uid', 'st_gid', 'st_mode', 'st_nlink')
    if any(getattr(before, name) != getattr(after, name) for name in identity):
        raise ValueError("evidence changed during verification")
    if before.st_ctime_ns != after.st_ctime_ns:
        raise EvidenceTimestampChanged("evidence changed during verification")
    return data


def tree_files(root):
    names = []

    def visit(directory, prefix):
        with os.scandir(directory) as entries:
            for entry in entries:
                name = evidence_path(prefix + entry.name)
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                    try:
                        visit(child, name + "/")
                    finally:
                        os.close(child)
                elif stat.S_ISREG(mode):
                    names.append(name)
                else:
                    raise ValueError("bundle contains a link or special file")

    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        visit(descriptor, "")
    finally:
        os.close(descriptor)
    return sorted(names)


def file_record(value):
    fields(value, "path bytes sha256")
    evidence_path(value["path"])
    integer(value["bytes"])
    digest(value["sha256"])


def manifest_record(value, round_id, host, plan_sha256):
    fields(value, "schema round host plan_sha256 files")
    schema(value["schema"])
    for name, expected in (("round", round_id), ("host", host), ("plan_sha256", plan_sha256)):
        if value[name] != expected:
            raise ValueError("manifest differs from its assigned " + name)
    sequence(value["files"], file_record)
    names = [item["path"] for item in value["files"]]
    if names != sorted(set(names)) or "manifest.json" in names:
        raise ValueError("manifest contains duplicate, unordered or self-referential files")
    return value


@dataclass(frozen=True)
class VerifiedBundle:
    root: Path
    manifest_sha256: str
    files: dict

    def read(self, name):
        evidence_path(name)
        if name not in self.files:
            raise ValueError("evidence is absent from the verified manifest")
        data = regular_bytes(self.root, name)
        item = self.files[name]
        if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise ValueError("evidence bytes differ from the verified manifest")
        return data

    def json(self, name):
        return load_json(self.read(name))


def verify_bundle(root, round_id, host, plan_sha256, expected_digest=None):
    root = Path(root)
    names = tree_files(root)
    data = regular_bytes(root, "manifest.json")
    actual = hashlib.sha256(data).hexdigest()
    if expected_digest is not None and digest(expected_digest) != actual:
        raise ValueError("host manifest differs from its snapshot digest")
    manifest = manifest_record(load_json(data), round_id, host, plan_sha256)
    files = {item["path"]: item for item in manifest["files"]}
    if sorted(files) != [name for name in names if name != "manifest.json"]:
        raise ValueError("manifest does not cover every published file")
    bundle = VerifiedBundle(root, actual, files)
    for name in files:
        bundle.read(name)
    return bundle


def publish_manifest(root, round_id, host, plan_sha256):
    root = Path(root)
    files = []
    for name in tree_files(root):
        if name == "manifest.json":
            continue
        data = regular_bytes(root, name, sync=True)
        files.append({"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    value = {"schema": 1, "round": round_id, "host": host, "plan_sha256": plan_sha256, "files": files}
    manifest_record(value, round_id, host, plan_sha256)
    atomic_json(root / "manifest.json", value)
    return verify_bundle(root, round_id, host, plan_sha256)
