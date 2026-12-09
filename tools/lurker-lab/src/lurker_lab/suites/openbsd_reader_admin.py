"""Run the sealed OpenBSD reader script in its administrator-owned fixture."""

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
from .openbsd_guard import boot_identity, guard_owner, root_directory, root_path
from .reader_seeds import BUNDLE_BYTES, BUNDLE_SHA256


FIXTURE_BASE = "/var/db/lurker-lab/openbsd-reader-fixtures"
CLI = "/usr/local/bin/lurker"
BACKEND = "/usr/local/libexec/lurker/backends/lurker-veracrypt-bsd"
SCRIPTS = ("test-openbsd-filesystem-imports.py", "test-filesystem-cli.py", "native_mount_snapshot.py")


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
    tools = bounded_regular_file(request["tools"], 16 * 1024**2)
    if hashlib.sha256(tools).hexdigest() != request["tools_sha256"]:
        raise ValueError("reader program archive differs from the frozen suite")
    with zipfile.ZipFile(io.BytesIO(tools)) as archive:
        lock = archive.read("lurker_lab/_assets/reader-seeds.json")
        for name in SCRIPTS:
            content = archive.read("lurker_lab/_assets/openbsd-readers/" + name)
            (directory / name).write_bytes(content)

    bundle = bounded_regular_file(request["bundle"], BUNDLE_BYTES)
    if len(bundle) != BUNDLE_BYTES or hashlib.sha256(bundle).hexdigest() != BUNDLE_SHA256:
        raise ValueError("reader seed archive differs from the frozen input")
    name = request["filesystem"]
    seed = load_json(lock)["seeds"][name]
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
    return path, seed


def run_reader(directory, request):
    seed_path, seed = create_reader_input(directory, request)
    argv = [sys.executable, "-E", "-s", "-B", str(directory / SCRIPTS[0]), "--binary", CLI, "--backend", BACKEND,
            "--root", str(directory), "--commit", request["product_commit"], "--filesystem", request["filesystem"],
            "--raw-image", str(seed_path), "--seed-sha256", seed["sha256"], "--cycles", "1"]
    if not request["try_create"]:
        argv.append("--reader-only")
    result = subprocess.run(argv, cwd=directory, stdin=subprocess.DEVNULL, capture_output=True,
                            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin",
                                 "HOME": str(directory), "LC_ALL": "C", "TZ": "UTC"})
    try:
        if len(result.stdout) > 16384:
            raise ValueError("reader summary exceeds its bound")
        summary = load_json(result.stdout)
        receipt = Path(summary["receipt"])
        if (receipt.name != "result.json" or receipt.parent.parent != directory
                or not receipt.parent.name.startswith("import-" + request["filesystem"] + "-")):
            raise ValueError("reader receipt is outside the admitted fixture")
        facts = load_json(bounded_regular_file(root_path(receipt, single=True), 65536))
    except (OSError, ValueError, KeyError, TypeError):
        return {"status": "uncertain", "exit": result.returncode}
    names = ("filesystem", "backend", "commit", "binary_sha256", "backend_sha256", "seed", "reader_extent",
             "native_reader", "native_reader_sha256", "cli_mount_0", "readonly_observed_0", "write_refused_0",
             "observed_sha256_0", "cli_unmount_0", "create_refused", "mount_remaining")
    return {"status": "observed", "exit": result.returncode, "record": {key: facts[key] for key in names if key in facts},
            "seed_preserved": (hash_file(seed_path) == seed["sha256"]
                               and hash_file(root_path(receipt.parent / "seed.img", single=True)) == seed["sha256"])}


def admin_main():
    data = sys.stdin.buffer.read(16385)
    if len(data) > 16384:
        raise ValueError("OpenBSD reader request exceeds its bound")
    request = load_json(data)
    guard_owner(request["owner"])
    name = request["transaction"]
    if re.fullmatch(r"[a-f0-9]{32}", name) is None:
        raise ValueError("invalid OpenBSD reader transaction")
    if request["filesystem"] not in {"apfs", "ext4", "xfs"} or type(request["try_create"]) is not bool:
        raise ValueError("invalid OpenBSD reader selection")
    root = root_directory(FIXTURE_BASE)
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
            raise ValueError("OpenBSD reader mount remains in the admitted fixture")
    if not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError("OpenBSD reader retirement requires descriptor-relative removal")
    shutil.rmtree(root_path(directory, directory=True))
    return {"status": "removed", "removed": not directory.exists()}


def administrator_source():
    header = "import hashlib,io,json,os,platform,re,shutil,stat,subprocess,sys,tarfile,zipfile\nfrom pathlib import Path\n"
    constants = (("FIXTURE_BASE", FIXTURE_BASE), ("CLI", CLI), ("BACKEND", BACKEND), ("SCRIPTS", SCRIPTS),
                 ("BUNDLE_BYTES", BUNDLE_BYTES), ("BUNDLE_SHA256", BUNDLE_SHA256))
    functions = (unique_object, reject_constant, load_json, root_path, root_directory, boot_identity, guard_owner,
                 bounded_regular_file, hash_file, installed_inputs, create_reader_input, run_reader, admin_main)
    return (header + "".join(f"{name} = {value!r}\n" for name, value in constants)
            + "\n".join(inspect.getsource(function) for function in functions)
            + "\nos.umask(0o077)\nprint(json.dumps(admin_main(),sort_keys=True))\n")
