"""Run the sealed BSD reader script in its administrator-owned fixture."""

import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile

from lurker_lab.common.records import reject_constant, unique_object
from .bundles import load_json
from lurker_lab.common import openbsd_guard
from . import pkg_guard
from lurker_lab.common.openbsd_guard import guard_owner, root_directory, root_path
from .reader_seeds import BUNDLE_BYTES, BUNDLE_SHA256


CLI = "/usr/local/bin/lurker"
BACKEND = "/usr/local/libexec/lurker/backends/lurker-veracrypt-bsd"
SUPPORT_SCRIPTS = ("test-filesystem-cli.py", "native_mount_snapshot.py")
HOST = "openbsd"


def bounded_regular_file(path, limit):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("reader input is not a bounded regular file")
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("reader input length changed during the read")
    return data


def hash_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def installed_inputs(request):
    for path, digest in ((CLI, request["cli_sha256"]), (BACKEND, request["backend_sha256"])):
        if hash_file(root_path(path, single=True)) != digest:
            raise ValueError("installed reader executable differs from its package record")


def create_reader_input(directory, request):
    host = request.get("host", HOST)
    script = "test-" + host + "-filesystem-imports.py"
    tools = bounded_regular_file(request["tools"], 16 * 1024**2)
    if hashlib.sha256(tools).hexdigest() != request["tools_sha256"]:
        raise ValueError("reader program archive differs from the frozen suite")
    with zipfile.ZipFile(io.BytesIO(tools)) as archive:
        lock = archive.read("lurker_lab/_assets/reader-seeds.json")
        for name in (script, *SUPPORT_SCRIPTS):
            content = archive.read("lurker_lab/_assets/bsd-readers/" + name)
            (directory / name).write_bytes(content)

    bundle = bounded_regular_file(request["bundle"], BUNDLE_BYTES)
    if len(bundle) != BUNDLE_BYTES or hashlib.sha256(bundle).hexdigest() != BUNDLE_SHA256:
        raise ValueError("reader seed archive differs from the frozen input")
    name = request["filesystem"]
    spec = load_json(lock)
    seed = spec["seeds"][name]
    path = directory / "reader.img"
    with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:gz") as archive:
        if archive.extractfile("reader-seeds.json").read() != lock:
            raise ValueError("reader bundle carries a different seed lock")
        member = archive.getmember(name + ".img")
        if not member.isreg() or member.size != seed["bytes"]:
            raise ValueError("reader seed does not match its locked size")
        with archive.extractfile(member) as incoming, path.open("xb") as output:
            shutil.copyfileobj(incoming, output)
    if hash_file(path) != seed["sha256"]:
        raise ValueError("reader seed does not match its locked digest")
    if host == "freebsd":
        # Project the seal into the standalone reader's native fixture format.
        extent = {key: seed["layout"][key] for key in ("block_bytes", "blocks")}
        receipt = {"schema": 1, "filesystem": "APFS", "encrypted": False, "detached": True,
                   "native_layout": {"readonly": True}, "payload": spec["payloads"],
                   "export": extent | {"bytes": seed["bytes"], "sha256": seed["sha256"]}}
        (directory / "apfs-receipt.json").write_text(json.dumps(receipt, sort_keys=True))
    return path, seed


def run_reader(directory, request):
    seed_path, seed = create_reader_input(directory, request)
    filesystem = request["filesystem"]
    script = directory / ("test-" + HOST + "-filesystem-imports.py")
    argv = [sys.executable, "-E", "-s", "-B", str(script), "--binary", CLI,
            "--root", str(directory), "--commit", request["product_commit"]]
    if HOST == "freebsd":
        argv.extend(("--backends", "veracrypt", "--filesystems", "apfs", "--apfs-seed", str(seed_path),
                     "--apfs-receipt", str(directory / "apfs-receipt.json")))
        prefix = "import-veracrypt-apfs-"
    else:
        argv.extend(("--backend", BACKEND, "--filesystem", filesystem, "--raw-image", str(seed_path),
                     "--seed-sha256", seed["sha256"], "--cycles", "1"))
        if not request["try_create"]:
            argv.append("--reader-only")
        prefix = "import-" + filesystem + "-"
    result = subprocess.run(argv, cwd=directory, stdin=subprocess.DEVNULL, capture_output=True,
                            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin",
                                 "HOME": str(directory), "LC_ALL": "C", "TZ": "UTC"})
    try:
        if len(result.stdout) > 16384:
            raise ValueError("reader summary exceeds its bound")
        summary = load_json(result.stdout)
        receipt = Path(summary["receipt"])
        if (receipt.name != "result.json" or receipt.parent.parent != directory
                or not receipt.parent.name.startswith(prefix)):
            raise ValueError("reader receipt is outside the admitted fixture")
        facts = load_json(bounded_regular_file(root_path(receipt, single=True), 65536))
    except (OSError, ValueError, KeyError, TypeError):
        return {"status": "uncertain", "exit": result.returncode}
    names = ("filesystem", "backend", "commit", "binary_sha256", "backend_sha256", "seed", "reader_extent",
             "native_reader", "native_reader_sha256", "cli_mount_0", "readonly_observed_0", "write_refused_0",
             "observed_sha256_0", "cli_unmount_0", "create_refused", "mount_remaining",
             "reader_provider", "readonly_observed", "cli_mount", "payload_sha256", "write_probe",
             "cli_unmount", "resources_restored")
    preserved = hash_file(seed_path) == seed["sha256"]
    if HOST == "openbsd":
        preserved = preserved and hash_file(root_path(receipt.parent / "seed.img", single=True)) == seed["sha256"]
    return {"status": "observed", "exit": result.returncode, "record": {key: facts[key] for key in names if key in facts},
            "seed_preserved": preserved}


def admin_main():
    data = sys.stdin.buffer.read(16385)
    if len(data) > 16384:
        raise ValueError("BSD reader request exceeds its bound")
    request = load_json(data)
    guard_owner(request["owner"])
    if request["host"] != HOST or request["owner"]["host_id"] != HOST:
        raise ValueError("reader request differs from its assigned BSD host")
    name = request["transaction"]
    if re.fullmatch(r"[a-f0-9]{32}", name) is None:
        raise ValueError("invalid BSD reader transaction")
    available = {"apfs"} if HOST == "freebsd" else {"apfs", "ext4", "xfs"}
    if (request["filesystem"] not in available or type(request["try_create"]) is not bool
            or HOST == "freebsd" and request["try_create"]):
        raise ValueError("invalid BSD reader selection")
    root = root_directory("/var/db/lurker-lab/" + HOST + "-reader-fixtures")
    directory = root / name
    claim = {key: value for key, value in request.items() if key != "action"}
    if request["action"] == "run":
        installed_inputs(request)
        directory.mkdir(mode=0o700)
        (directory / "claim.json").write_text(json.dumps(claim, sort_keys=True))
        observed = run_reader(directory, request)
        return observed
    if request["action"] != "retire" or load_json(root_path(directory / "claim.json", single=True).read_bytes()) != claim:
        raise ValueError("reader retirement requires the original fixture claim")
    for child in root_path(directory, directory=True).glob("import-*"):
        if any(os.path.ismount(child / name) for name in ("mount", "native")):
            raise ValueError("BSD reader mount remains in the admitted fixture")
    if not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError("BSD reader retirement requires descriptor-relative removal")
    shutil.rmtree(root_path(directory, directory=True))
    return {"status": "removed", "removed": not directory.exists()}


def administrator_source(host="openbsd"):
    header = "import hashlib,io,json,os,platform,re,shutil,stat,subprocess,sys,tarfile,zipfile\nfrom pathlib import Path\n"
    if host == "openbsd":
        guard = (openbsd_guard.root_path, openbsd_guard.root_directory, openbsd_guard.boot_identity, openbsd_guard.guard_owner)
    elif host == "freebsd":
        guard = (pkg_guard.root_path, pkg_guard.root_directory, pkg_guard.boot_fields, pkg_guard.boot_matches, pkg_guard.guard_owner)
    else:
        raise ValueError("native reader administrator path requires FreeBSD or OpenBSD")
    constants = (("HOST", host), ("CLI", CLI), ("BACKEND", BACKEND), ("SUPPORT_SCRIPTS", SUPPORT_SCRIPTS),
                 ("BUNDLE_BYTES", BUNDLE_BYTES), ("BUNDLE_SHA256", BUNDLE_SHA256))
    functions = (unique_object, reject_constant, load_json, *guard,
                 bounded_regular_file, hash_file, installed_inputs, create_reader_input, run_reader, admin_main)
    return (header + "".join(f"{name} = {value!r}\n" for name, value in constants)
            + "\n".join(inspect.getsource(function) for function in functions)
            + "\nos.umask(0o077)\nprint(json.dumps(admin_main(),sort_keys=True))\n")
