"""Transfer only the frozen round inputs through a deterministic regular-file TAR."""

import gzip
import io
from pathlib import Path
import shutil
import tarfile

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import private_directory
from .bundles import regular_bytes
from .frozen import verify_archive
from .schema import digest, evidence_path


def pack_inputs(root, destination):
    frozen = verify_archive(root)
    contents = {"inputs.json": regular_bytes(root, "inputs.json"), **frozen["files"]}
    destination = Path(destination)
    private_directory(destination.parent)
    with destination.open("xb") as output, gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in sorted(contents.items()):
                member = tarfile.TarInfo(name)
                member.uid = member.gid = member.mtime = 0
                member.mode, member.size = 0o600, len(data)
                archive.addfile(member, io.BytesIO(data))
    return {"sha256": sha256_file(destination), "bytes": destination.stat().st_size}


def unpack_inputs(archive, expected_sha256, destination):
    archive, destination = Path(archive), Path(destination)
    if archive.is_symlink() or not archive.is_file() or sha256_file(archive) != digest(expected_sha256):
        raise ValueError("round input transfer differs from its assigned digest")
    if destination.exists() or destination.is_symlink():
        raise ValueError("native input extraction already exists; do not restart this operation")
    private_directory(destination)
    seen, total = set(), 0
    with tarfile.open(archive, "r:gz") as source:
        for member in source:
            name = evidence_path(member.name)
            if (member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE} or member.pax_headers or name in seen
                    or member.uid != 0 or member.gid != 0 or member.mode != 0o600 or not 0 <= member.size <= 8 * 1024**3):
                raise ValueError("round input transfer has duplicate, linked or unsafe members")
            total += member.size
            if total > 8 * 1024**3 or len(seen) >= 250000:
                raise ValueError("round input transfer exceeds its expansion limit")
            seen.add(name)
            target = destination / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with source.extractfile(member) as incoming, target.open("xb") as output:
                shutil.copyfileobj(incoming, output)
            target.chmod(0o600)
            if target.stat().st_size != member.size:
                raise ValueError("round input transfer has a truncated member")
    frozen = verify_archive(destination)
    if seen != set(frozen["files"]) | {"inputs.json"}:
        raise ValueError("round transfer contains an unplanned input file")
    return frozen
