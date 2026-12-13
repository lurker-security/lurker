"""Transfer only the assigned host's native package outside the shared input TAR."""

from pathlib import Path

from lurker_lab.common.source import transfer_file
from .portable import verify_file


def incoming_path(work_root, record):
    return Path(work_root) / (record["sha256"] + Path(record["path"]).suffix)


def transfer_package(transport, python, package_root, work_root, record):
    if "problem" in record:
        return
    source = Path(package_root) / record["path"]
    if source.parent.is_symlink():
        raise ValueError("linked package directory")
    verify_file(source, record)
    received = transfer_file(transport, python, source, work_root)
    if received != str(incoming_path(work_root, record)):
        raise ValueError("native package transfer has an unexpected identity")


def receive_package(work_root, job, record, *, resume=False):
    """Consume the digest-named transfer once. Recheck the private file on resume."""
    if "problem" in record:
        return
    target = Path(job) / "packages" / record["path"]
    if not resume:
        source = incoming_path(work_root, record)
        verify_file(source, record)
        target.parent.mkdir(mode=0o700, parents=True)
        source.rename(target)
    if target.parent.is_symlink():
        raise ValueError("linked package directory")
    verify_file(target, record)
