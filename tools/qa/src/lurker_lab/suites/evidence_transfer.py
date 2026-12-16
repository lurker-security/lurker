"""Move closed host bundles without trusting TAR links, modes or member names."""

import gzip
import io
from pathlib import Path
import shutil
import tarfile

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import private_directory
from .bundles import regular_bytes, verify_bundle
from .schema import digest, evidence_path


def pack_bundle(root, destination, round_id, host, plan_sha256, manifest_sha256):
    bundle = verify_bundle(root, round_id, host, plan_sha256, manifest_sha256)
    destination = Path(destination)
    private_directory(destination.parent)
    with destination.open("xb") as output, gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|") as archive:
            for name in sorted(["manifest.json", *bundle.files]):
                data = regular_bytes(bundle.root, name) if name == "manifest.json" else bundle.read(name)
                member = tarfile.TarInfo(name)
                member.uid = member.gid = member.mtime = 0
                member.mode, member.size = 0o600, len(data)
                archive.addfile(member, io.BytesIO(data))
    return {"sha256": sha256_file(destination), "bytes": destination.stat().st_size, "manifest_sha256": bundle.manifest_sha256}


def unpack_bundle(archive, expected_sha256, destination, round_id, host, plan_sha256, manifest_sha256):
    archive, destination = Path(archive), Path(destination)
    if archive.is_symlink() or not archive.is_file() or sha256_file(archive) != digest(expected_sha256):
        raise ValueError("host bundle transfer digest mismatch")
    if destination.exists() or destination.is_symlink():
        raise ValueError("incoming host bundle already exists")
    private_directory(destination)
    seen, total = set(), 0
    with tarfile.open(archive, "r:gz") as source:
        for member in source:
            name = evidence_path(member.name)
            allowed_pax = not member.pax_headers or member.pax_headers == {"path": name}
            if (member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE} or not allowed_pax or name in seen
                    or member.uid != 0 or member.gid != 0 or member.mode != 0o600 or not 0 <= member.size <= 8 * 1024**3):
                raise ValueError("host bundle transfer contains linked, duplicated or unsafe members")
            total += member.size
            if total > 8 * 1024**3 or len(seen) >= 250000:
                raise ValueError("host bundle transfer exceeds its expansion limit")
            seen.add(name)
            path = destination / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with source.extractfile(member) as incoming, path.open("xb") as output:
                shutil.copyfileobj(incoming, output)
            path.chmod(0o600)
            if path.stat().st_size != member.size:
                raise ValueError("host bundle transfer contains a truncated member")
    return verify_bundle(destination, round_id, host, plan_sha256, manifest_sha256)
