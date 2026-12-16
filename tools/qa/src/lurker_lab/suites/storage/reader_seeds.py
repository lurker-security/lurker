"""Admit the sealed V03 input bundle before a native reader runs."""

import hashlib
from importlib.resources import files
import io
import os
from pathlib import Path
import stat
import tarfile

from lurker_lab.common.assets import source_path
from lurker_lab.common.records import atomic_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import load_json


BUNDLE_NAME = "reader-seeds-v1.tar.gz"
BUNDLE_BYTES = 1364415
BUNDLE_SHA256 = "82c0e99fe8aa43da9061fb5fc6b7ffc53dab9f5726c7578c7e31c005bc93a56f"


def seed_lock():
    name = "_assets/reader-seeds.json"
    resource = files("lurker_lab").joinpath(name)
    if resource.is_file():
        return resource.read_bytes()
    return source_path(Path(__file__).resolve().parents[2], name).read_bytes()


def read_sealed_bundle(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != BUNDLE_BYTES:
            raise ValueError("reader seed bundle must be a regular file with the sealed length")
        data = stream.read(BUNDLE_BYTES + 1)
    if len(data) != BUNDLE_BYTES or hashlib.sha256(data).hexdigest() != BUNDLE_SHA256:
        raise ValueError("reader seed bundle differs from its sealed digest")
    return data


def verify_reader_bundle(data):
    lock = seed_lock()
    seeds = load_json(lock)["seeds"]
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        members = archive.getmembers()
        expected = [("reader-seeds.json", len(lock))]
        expected.extend((f"{name}.img", seed["bytes"]) for name, seed in sorted(seeds.items()))
        if ([(item.name, item.size) for item in members] != expected
                or any(not item.isreg() or item.pax_headers for item in members)):
            raise ValueError("reader seed bundle has an unexpected member inventory")
        with archive.extractfile(members[0]) as stream:
            if stream.read() != lock:
                raise ValueError("reader seed bundle carries a different fixture lock")
        for member, name in zip(members[1:], sorted(seeds), strict=True):
            with archive.extractfile(member) as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != seeds[name]["sha256"]:
                    raise ValueError(f"reader seed differs from its locked digest: {name}")
    return {name: {"bytes": seed["bytes"], "sha256": seed["sha256"]} for name, seed in seeds.items()}


def prepare_reader_seeds(path, cache):
    data = read_sealed_bundle(path)
    seeds = verify_reader_bundle(data)
    destination = private_directory(cache) / BUNDLE_NAME
    if destination.exists() or destination.is_symlink():
        read_sealed_bundle(destination)
    else:
        atomic_bytes(destination, data)
    return {"schema": 1, "status": "ready", "path": str(destination), "bytes": len(data),
            "sha256": BUNDLE_SHA256, "seeds": seeds}
