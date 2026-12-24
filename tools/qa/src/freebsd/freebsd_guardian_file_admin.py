"""Stage FreeBSD guardian cases in a private, lock-bound test fixture."""

import inspect
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import shutil
import stat
import subprocess
import sys

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file, hash_file
from lurker_lab.suites.bsd.bsd_storage_access import TRAVERSAL_CONTROL
from lurker_lab.suites.bundles import load_json
from .freebsd_backing_admin import CLI, ENVIRONMENT, PDF_BYTES, PDF_SHA256, stage_backing_inputs
from .freebsd_fstat import freebsd_fstat_empty
from .freebsd_fuse_filesystem import FREEBSD_MD_FILESYSTEM_MOUNTS
from .freebsd_storage_release import require_released_native_sessions
from .freebsd_virtual_disk import idle_ctl, prepare_disk, retire_disk
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, guard_owner, root_directory, root_path


OBSERVER = "freebsd-platform/test-freebsd-guardian-close.py"
PARTITION_OBSERVER = "freebsd-platform/test-freebsd-partition-identity.py"
SCRIPTS = (OBSERVER, "bsd-readers/test-filesystem-cli.py", "bsd-readers/native_mount_snapshot.py")
FIXTURE_ROOT = "/srv/build/lurker/protected/lab/freebsd-guardian-fixtures"
GUARDIAN = "/usr/local/libexec/lurker/filesystems/lklfuse-host-guardian"
FILE_SIZES = {"xfs": "0.5", "btrfs": "4"}
NATIVE_PARTITIONS = {"ufs1": "ufs", "ufs2": "ufs", **FREEBSD_MD_FILESYSTEM_MOUNTS}
STORAGE_ACTIONS = ("prepare-storage", "retire-storage", "verify-storage-partition")
DISK_ACTIONS = ("prepare-disk", "retire-disk")
READ_RECEIPT = """import os,sys
fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as stream:sys.stdout.buffer.write(stream.read(65537))"""


def guardian_file_request(request):
    fields = {"owner", "transaction", "backend", "filesystem", "product_commit", "tools", "tools_sha256",
              "cli_sha256", "guardian_sha256", "pdf", "action"}
    if (not isinstance(request, dict) or set(request) not in (fields, fields | {"assignments"})
            or request["backend"] not in ("geli", "veracrypt")
            or request["filesystem"] not in (*FILE_SIZES, *NATIVE_PARTITIONS)
            or request["action"] not in ("run", "retire", *STORAGE_ACTIONS, *DISK_ACTIONS)):
        raise ValueError("guardian test requires its original case and action")
    native_partition = request["filesystem"] in NATIVE_PARTITIONS
    disk_action = request["action"] in DISK_ACTIONS
    if disk_action and "assignments" in request:
        raise ValueError("A private disk cannot replace a site assignment")
    if native_partition and (request["guardian_sha256"] is not None or not disk_action
                             and (request["action"] not in STORAGE_ACTIONS or "assignments" not in request)):
        raise ValueError("native storage requires its original assigned partition request")
    if request["action"] == "verify-storage-partition" and "assignments" not in request:
        raise ValueError("guardian storage partition verification requires site assignments")
    lengths = {"transaction": 32, "product_commit": 40, "tools_sha256": 64, "cli_sha256": 64}
    if not native_partition:
        lengths["guardian_sha256"] = 64
    for name, length in lengths.items():
        if not isinstance(request[name], str) or re.fullmatch(rf"[a-f0-9]{{{length}}}", request[name]) is None:
            raise ValueError("guardian file test has an invalid frozen identity")
    if "assignments" in request:
        assignments = request["assignments"]
        required = {"kind", "serial", "bytes", "transport", "partition_uuid"}
        if (not isinstance(assignments, list) or not assignments
                or any(not isinstance(item, dict)
                       or set(item) != (required | {"backing"} if item.get("kind") == "virtual-disk" else required)
                       or not all(isinstance(item[key], str) and item[key] for key in required - {"bytes"})
                       or type(item["bytes"]) is not int or item["bytes"] <= 0 for item in assignments)
                or len({item["serial"] for item in assignments}) != len(assignments)):
            raise ValueError("guardian partition test requires bounded, distinct site assignments")
        if any(item["kind"] == "virtual-disk" for item in assignments):
            disk = Path(FIXTURE_ROOT) / ("disk-" + request["transaction"])
            claim = load_json(bounded_regular_file(root_path(disk / "claim.json", single=True), 16384))
            original = {key: value for key, value in request.items() if key not in ("action", "assignments")}
            if claim["request"] != original or assignments != [claim["assignment"]]:
                raise ValueError("The local CAM disk does not belong to this case")
    return guard_owner(request["owner"])


def guardian_native(argv):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=ENVIRONMENT, timeout=30)
    return {"exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def original_partition(directory, claim):
    program = root_path(directory / Path(PARTITION_OBSERVER).name, single=True)
    observe = runpy.run_path(str(program))["observe"]
    return observe(claim["assignment"], claim["filesystem"])


def choose_partition(directory, request, uid):
    for assignment in sorted(request["assignments"], key=lambda item: (item["kind"], item["serial"])):
        claim = {"uid": uid, "backend": request["backend"], "filesystem": request["filesystem"], "assignment": assignment}
        try:
            identity = original_partition(directory, claim)
        except (OSError, ValueError, SyntaxError, subprocess.SubprocessError):
            if assignment["kind"] == "virtual-disk":
                raise
            continue
        if assignment["kind"] == "virtual-disk":
            disk = Path(FIXTURE_ROOT) / ("disk-" + request["transaction"])
            original = load_json(bounded_regular_file(root_path(disk / "partition.json", single=True), 16384))
            if identity != original:
                raise ValueError("The private partition changed after attachment")
        return claim | {"identity": identity}
    return None


def guardian_refs_absent(directory, target, source, partition=None):
    prefix = os.fsencode(directory) + b"/"
    inventories = (("/sbin/mount", "-p"), ("/sbin/mdconfig", "-lv"), ("/bin/ps", "-axww", "-o", "command="))
    for argv in inventories:
        data = guardian_native(argv)
        if data["exit"] != 0 or data["stderr"] or len(data["stdout"]) > 32 * 1024**2 or prefix in data["stdout"]:
            return False
    if target.is_symlink() or os.path.ismount(target):
        return False
    registry = Path("/var/run/lurker-run/0/bsd")
    if registry.exists():
        for path in root_path(registry, directory=True).glob("*.json"):
            record = load_json(bounded_regular_file(root_path(path, single=True), 1024**2))
            if any(isinstance(record.get(key), str) and Path(record[key]).is_relative_to(directory)
                   for key in ("source", "intended_mountpoint", "create_target")):
                return False
            if partition is not None and record.get("source") == str(source):
                return False
    if partition is not None and original_partition(directory, partition) != partition["identity"]:
        return False
    paths = [str(target)]
    if partition is None and source is not None and os.path.lexists(source):
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return False
        paths.append(str(source))
    freebsd_fstat_empty(paths, guardian_native)
    return True


def guardian_receipt(result, directory, login_command, partition=None):
    if not 0 < len(result.stdout) <= 8192:
        raise ValueError("guardian file test did not return a bounded receipt name")
    path = Path(load_json(result.stdout)["receipt"])
    work = directory / "scratch" / "work"
    if (path.parent.parent != work or path.name != "result.json"
            or re.fullmatch(r"lurker-fs-cli-[a-z0-9_]{8}", path.parent.name) is None):
        raise ValueError("guardian file receipt is outside the assigned fixture")
    data = guardian_native([*login_command, "-I", "-S", "-B", "-c", READ_RECEIPT, str(path)])
    if data["exit"] != 0 or data["stderr"] or not 0 < len(data["stdout"]) <= 65536:
        raise ValueError("guardian file receipt is outside its size bound")
    record = load_json(data["stdout"])
    source = Path(partition["identity"]["source"]) if partition is not None else path.with_name("vault.img")
    if record.get("source") != str(source) or record.get("mountpoint") != str(directory / "scratch" / "mount"):
        raise ValueError("guardian file receipt changed its test source or mountpoint")
    names = ("os", "commit", "binary_sha256", "status", "backend", "filesystem", "credential", "sudo_cli", "source_kind",
             "input_sha256", "write_sha256", "append_sha256", "verify_sha256", "initial_root_metadata", "mount_remaining")
    facts = {key: record[key] for key in names if key in record}
    facts["commands"] = [{key: action[key] for key in ("action", "exit_code", "timed_out", "prompts", "guardian_close") if key in action}
                         for action in record["cases"]]
    return source, facts


def administer_guardian_storage(directory, request, claim):
    owner = request["owner"]
    scratch = directory / "scratch"
    work, plain = scratch / "work", scratch / "plain"
    source, target = work / "vault.img", plain / "mount"
    record_path = directory / "storage-layout.json"
    partition_path = directory / "partition-claim.json"
    uses_device = "assignments" in request

    def layout():
        return [[info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]
                for info in (path.lstat() for path in (work, plain, target))]

    if request["action"] == "prepare-storage":
        if request["filesystem"] in FILE_SIZES and hash_file(root_path(Path(GUARDIAN).resolve(strict=True), single=True)) != request["guardian_sha256"]:
            raise ValueError("installed guardian differs from its admitted digest")
        directory.mkdir(mode=0o755)
        directory.chmod(0o755)
        scripts = (OBSERVER, PARTITION_OBSERVER) if uses_device else (OBSERVER,)
        stage_backing_inputs(directory, request, scripts)
        partition = choose_partition(directory, request, owner["uid"]) if uses_device else None
        if uses_device and partition is None:
            if not shutil.rmtree.avoids_symlink_attacks:
                raise ValueError("guardian fixture retirement requires descriptor-relative removal")
            shutil.rmtree(root_path(directory, directory=True))
            guard_owner(owner)
            return {"status": "blocked", "probe": "no-matching-idle-gpt-partition"}
        if partition is not None:
            with partition_path.open("x") as stream:
                os.fchmod(stream.fileno(), 0o600)
                json.dump(partition, stream, sort_keys=True)
            source = Path(partition["identity"]["source"])
        account = pwd.getpwuid(owner["uid"])
        for path in (work, plain, target):
            path.mkdir(mode=0o700)
            if path == plain and request["filesystem"] in FILE_SIZES:
                # The guardian requires administrator-controlled ancestors above its caller-owned mount leaf.
                path.chmod(0o755)
                with (path / "traversal-control").open("xb") as marker:
                    marker.write(TRAVERSAL_CONTROL)
                    os.fchmod(marker.fileno(), 0o644)
            else:
                os.chown(path, account.pw_uid, account.pw_gid)
        with record_path.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({"claim": claim, "layout": layout()}, stream, sort_keys=True)
        guard_owner(owner)
        return {"status": "prepared", "source": str(source), "mountpoint": str(target),
                **({"partition": partition["identity"]} if partition else {})}

    record = load_json(bounded_regular_file(root_path(record_path, single=True), 16384))
    if record != {"claim": claim, "layout": layout()}:
        raise ValueError("guardian storage verification requires its original fixture")
    partition = load_json(bounded_regular_file(root_path(partition_path, single=True), 16384)) if uses_device else None
    if partition is not None:
        if (partition["assignment"] not in request["assignments"] or partition["uid"] != owner["uid"]
                or partition["backend"] != request["backend"] or partition["filesystem"] != request["filesystem"]):
            raise ValueError("guardian storage changed its assigned partition")
        source = Path(partition["identity"]["source"])
    if request["action"] == "verify-storage-partition":
        identity = original_partition(directory, partition)
        if identity != partition["identity"]:
            raise ValueError("guardian storage partition changed after native release")
        guard_owner(owner)
        return {"status": "verified", "partition": identity}
    if not shutil.rmtree.avoids_symlink_attacks or not guardian_refs_absent(directory, target, source, partition):
        raise ValueError("guardian storage retirement requires its original released fixture")
    shutil.rmtree(root_path(directory, directory=True))
    guard_owner(owner)
    return {"status": "removed", "removed": True}


def administer_disk(root, request, claim):
    disk = root / ("disk-" + request["transaction"])
    prepare = request["action"] == "prepare-disk"
    if prepare:
        disk.mkdir(mode=0o700)
        stage_backing_inputs(disk, request, (PARTITION_OBSERVER,))
    observer = root_path(disk / Path(PARTITION_OBSERVER).name, single=True)
    probe = runpy.run_path(str(observer))
    if prepare:
        result = prepare_disk(disk, claim, probe)
        if result["status"] == "attached":
            return result
    else:
        retire_disk(disk, claim, probe, guardian_native)
        result = {"status": "removed"}
        for name in ("claim.json", "partition.json"):
            root_path(disk / name, single=True).unlink()
    guard_owner(request["owner"])
    root_path(disk / "scratch", directory=True).rmdir()
    root_path(disk / "bitcoin.pdf", single=True).unlink()
    observer.unlink()
    disk.rmdir()
    return result


def administer_guardian_file(request):
    owner = guardian_file_request(request)
    root = root_directory(FIXTURE_ROOT, mode=0o755)
    directory = root / request["transaction"]
    claim = {key: value for key, value in request.items() if key != "action"}
    if request["action"] in DISK_ACTIONS:
        return administer_disk(root, request, claim)
    if request["action"] in STORAGE_ACTIONS:
        return administer_guardian_storage(directory, request, claim)
    target = directory / "scratch" / "mount"
    partition_path = directory / "partition-claim.json"
    uses_device = "assignments" in request
    if request["action"] == "run":
        if hash_file(root_path(Path(GUARDIAN).resolve(strict=True), single=True)) != request["guardian_sha256"]:
            raise ValueError("installed guardian differs from its admitted digest")
        directory.mkdir(mode=0o755)
        directory.chmod(0o755)
        (directory / "claim.json").write_text(json.dumps(claim, sort_keys=True))
        scripts = (*SCRIPTS, PARTITION_OBSERVER) if uses_device else SCRIPTS
        scratch = stage_backing_inputs(directory, request, scripts)
        partition = choose_partition(directory, request, owner["uid"]) if uses_device else None
        if uses_device and partition is None:
            if not shutil.rmtree.avoids_symlink_attacks:
                raise ValueError("guardian fixture retirement requires descriptor-relative removal")
            shutil.rmtree(root_path(directory, directory=True))
            guard_owner(owner)
            return {"status": "blocked", "probe": "no-matching-idle-gpt-partition"}
        if partition is not None:
            with partition_path.open("x") as stream:
                os.fchmod(stream.fileno(), 0o600)
                json.dump(partition, stream)
        account = pwd.getpwuid(owner["uid"])
        for label in ("work", "mount", "home", "tmp"):
            path = scratch / label
            path.mkdir(mode=0o700)
            os.chown(path, account.pw_uid, account.pw_gid)
        login = ["/usr/local/bin/sudo", "-n", "-u", account.pw_name, "--", "/usr/bin/env",
                 "HOME=" + str(scratch / "home"), "TMPDIR=" + str(scratch / "tmp"), sys.executable]
        filesystem = request["filesystem"]
        argv = [*login, "-E", "-s", "-B", str(directory / "test-filesystem-cli.py"),
                "--root", str(scratch / "work"), "--mountpoint", str(target), "--binary", CLI, "--sudo-cli",
                "--commit", request["product_commit"], "--pdf", str(directory / "bitcoin.pdf"),
                "--backend", request["backend"], "--filesystem", filesystem, "--size-gb", FILE_SIZES[filesystem],
                "--freebsd-guardian-close", str(directory / Path(OBSERVER).name)]
        if partition is not None:
            argv.extend(["--freebsd-device", partition["identity"]["source"], "--freebsd-partition-claim", str(partition_path)])
        result = subprocess.run(argv, cwd=directory, env=ENVIRONMENT, stdin=subprocess.DEVNULL, capture_output=True)
        try:
            source, facts = guardian_receipt(result, directory, login, partition)
            released = guardian_refs_absent(directory, target, source, partition)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return {"status": "uncertain", "exit": result.returncode}
        if released:
            (directory / "released.json").write_text(json.dumps({"source": str(source)}))
        return {"status": "observed", "exit": result.returncode, "facts": facts, "resources_restored": released,
                **({"partition": partition["identity"]} if partition is not None else {})}

    if load_json(root_path(directory / "claim.json", single=True).read_bytes()) != claim:
        raise ValueError("guardian fixture retirement requires its original claim")
    record = load_json(root_path(directory / "released.json", single=True).read_bytes())
    source = Path(record["source"])
    partition = load_json(root_path(partition_path, single=True).read_bytes()) if uses_device else None
    if partition is not None:
        valid_source = partition["assignment"] in request["assignments"] and str(source) == partition["identity"]["source"]
    else:
        valid_source = source.name == "vault.img" and source.parent.parent == directory / "scratch" / "work"
    if not valid_source or not shutil.rmtree.avoids_symlink_attacks or not guardian_refs_absent(directory, target, source, partition):
        raise ValueError("guardian fixture retirement requires confirmed native release")
    shutil.rmtree(root_path(directory, directory=True))
    guard_owner(owner)
    return {"status": "removed", "removed": not directory.exists()}


def guardian_file_program():
    constants = {key: globals()[key] for key in ("CLI", "ENVIRONMENT", "PDF_BYTES", "PDF_SHA256", "OBSERVER", "PARTITION_OBSERVER", "SCRIPTS",
                                                    "FIXTURE_ROOT", "GUARDIAN", "FILE_SIZES", "NATIVE_PARTITIONS",
                                                    "STORAGE_ACTIONS", "DISK_ACTIONS", "READ_RECEIPT", "TRAVERSAL_CONTROL")}
    functions = (unique_object, reject_constant, load_json, root_path, root_directory, boot_fields, boot_matches, guard_owner,
                 bounded_regular_file, hash_file, stage_backing_inputs, freebsd_fstat_empty, guardian_file_request,
                 guardian_native, original_partition, choose_partition, guardian_refs_absent, guardian_receipt,
                 save_record, require_released_native_sessions, idle_ctl, prepare_disk, retire_disk, administer_disk,
                 administer_guardian_storage, administer_guardian_file)
    return ("import hashlib,io,json,os,pwd,re,runpy,secrets,shutil,stat,subprocess,sys,time,zipfile\n"
            + "from pathlib import Path\nimport xml.etree.ElementTree as ET\n"
            + "".join(f"{name} = {value!r}\n" for name, value in constants.items())
            + "\n".join(inspect.getsource(function) for function in functions)
            + "\nos.umask(0o077)\npacket=sys.stdin.buffer.read(16385)\n"
            + "if len(packet)>16384: raise ValueError('guardian file request exceeds its bound')\n")


def administrator_guardian_file_source():
    return guardian_file_program() + "print(json.dumps(administer_guardian_file(load_json(packet)),sort_keys=True))\n"
