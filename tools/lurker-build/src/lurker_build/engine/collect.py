"""Collect verified files from a terminal Build without replaying the build."""

import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from lurker_build.common.assertions import compare
from lurker_build.common.capacity import allocation_capacity
from lurker_build.common.packages import SUFFIX, target, validate_manifest
from lurker_build.common.records import sha256_file, sync_directory
from lurker_build.common.source import private_directory
from lurker_build.common.transport.ssh import RemoteError, ssh_options
from lurker_build.common.validation import digest, integer
from .netbsd_build import HAMMER2_ARTIFACT
from .pipeline import package_name, recipes
from .stage import BuildStopped


def matches(path, size, sha):
    return (not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1
            and path.stat().st_size == size and sha256_file(path) == sha)


def packages_match(directory, plan, name, result):
    if (directory / name).is_symlink():
        return False
    files = {package_name(name): result["package"]}
    if name == "netbsd" and "hammer2" in plan:
        files[plan["hammer2"]] = result.get("hammer2")
    return all(record and record["path"] == path and matches(directory / path, record["bytes"], record["sha256"])
               for path, record in files.items())


def fetch(host, remote, destination, record, timeout):
    fetch_files(host, [(remote, destination, record)], timeout)


def fetch_files(host, files, timeout):
    """Fetch one directory's files in order. Receipt sizes delimit the byte stream."""
    pending = []
    for remote, destination, record in files:
        size, sha = integer(record["bytes"]), digest(record["sha256"])
        if destination.exists() or destination.is_symlink():
            if not matches(destination, size, sha):
                raise ValueError("refusing to replace previously collected bytes")
            continue
        pending.append((remote, destination, size, sha))
    if not pending:
        return
    parent = private_directory(pending[0][1].parent)
    expected = sum(row[2] for row in pending)
    capacity = allocation_capacity({"transfer": (parent, expected * (2 if len(pending) > 1 else 1))})
    if not capacity["ready"]:
        raise BuildStopped("BLOCKED", "Insufficient storage for collection " + str(capacity))
    command = shlex.join(["/bin/cat", *(str(row[0]) for row in pending)])
    with tempfile.TemporaryDirectory(dir=parent, prefix=".receive-") as directory:
        staged = Path(directory) / "partial"
        with staged.open("xb") as stream:
            try:
                result = subprocess.run([*ssh_options(host), host.ssh, command],
                                        stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.PIPE, timeout=timeout)
            except subprocess.TimeoutExpired as error:
                raise RemoteError("Build file transfer timed out") from error
            if result.returncode == 255:
                raise RemoteError("Build file transfer interrupted")
            if result.returncode:
                raise ValueError("remote Build file unavailable")
            stream.flush()
            os.fsync(stream.fileno())
        if staged.stat().st_size != expected:
            raise ValueError("received Build files differ from their native sizes")
        with staged.open("rb") as stream:
            for index, (_, destination, size, sha) in enumerate(pending):
                part = staged
                if len(pending) > 1:
                    part = Path(directory) / str(index)
                    with part.open("xb") as output:
                        remaining = size
                        while remaining:
                            data = stream.read(min(remaining, 1024**2))
                            if not data:
                                raise ValueError("truncated Build log")
                            output.write(data)
                            remaining -= len(data)
                        output.flush()
                        os.fsync(output.fileno())
                if not matches(part, size, sha):
                    raise ValueError("received Build file differs from its native digest")
                os.link(part, destination)
                part.unlink()
        sync_directory(parent)


def collect(root, plan, host, remote, result, timeout):
    name = host.id
    if (result["operation"] != plan["operation"] or result["host"] != name
            or result["status"] not in {"PASS", "FAIL", "ERROR", "BLOCKED", "ABORTED"}):
        raise ValueError("terminal Build result differs from the requested operation")
    logs = []
    for stage in result["stages"]:
        for item in stage["logs"]:
            path = item["path"]
            if not re.fullmatch(r"logs/[a-z0-9-]+\.txt", path):
                raise ValueError("invalid native log path")
            logs.append((remote / path, root / "hosts" / name / path, item))
    fetch_files(host, logs, timeout())
    if result["status"] != "PASS":
        return
    if plan.get("controls"):
        from .validation import recipes as source_recipes
        if result["package"] is not None or "artifact" in result:
            raise ValueError("unexpected release from source validation")
        verify_checks(source_recipes(name, plan["lockfile_sha256"]), result)
        return
    verify_release(plan, name, result)
    package = result["package"]
    output = Path(plan["output"])
    files = [(remote / result["artifact"], output / package["path"], package)]
    if name == "netbsd" and "hammer2" in plan:
        files.append((remote / HAMMER2_ARTIFACT, output / plan["hammer2"], result["hammer2"]))
    fetch_files(host, files, timeout())


def verify_checks(expected, result):
    if (result["lock_retained"] or result["retained"]
            or [stage["stage"] for stage in result["stages"]] != list(expected)):
        raise ValueError("incomplete or unresolved native release")
    for stage in result["stages"]:
        checks = stage["checks"]
        required = expected[stage["stage"]]["assertions"]
        if stage["status"] != "PASS" or len(checks) != len(required):
            raise ValueError("native release lacks required checks")
        for check, assertion in zip(checks, required, strict=True):
            if not assertion.items() <= check.items() or check["status"] != "PASS":
                raise ValueError("native release differs from its required checks")
            if not compare(assertion["comparison"], assertion["expected"], check["observed"]):
                raise ValueError("native release failed a required check")


def verify_release(plan, name, result):
    verify_checks(recipes(name, plan["version"]), result)
    if name == "netbsd" and "hammer2" in plan:
        companion = result["hammer2"]
        exits = [cmd["exit"] for cmd in result["stages"][-1]["commands"] if cmd["label"] == "hammer2-package-exit"]
        if exits != [0] or companion["path"] != plan["hammer2"] or integer(companion["bytes"], 1) > 8 * 1024**3:
            raise ValueError("unexpected NetBSD HAMMER2 package")
        digest(companion["sha256"])
    package = result["package"]
    filename = "b04-staged.dmg" if name == "macos" else "b05-candidate" + SUFFIX[name]
    validate_manifest({"schema": 1, "packages": {name: package}})
    if (not target(name).items() <= package.items() or package["path"] != package_name(name)
            or package["version"] != plan["version"] or package["product_commit"] != plan["product"]["commit"]
            or result["artifact"] != "evidence/" + filename or package["bytes"] > 8 * 1024**3):
        raise ValueError("unexpected Build package identity")
