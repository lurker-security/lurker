"""Stage the frozen FreeBSD PEFS procedure and publish bounded native facts."""

import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import sys
import zipfile

from lurker_lab.common.records import reject_constant, unique_object
from .bsd_reader_admin import bounded_regular_file, hash_file
from .bundles import load_json
from .catalog import BITCOIN
from .pkg_guard import boot_fields, boot_matches, guard_owner, root_directory, root_path


PEFS_ROOT = "/var/db/lurker-lab/freebsd-pefs-fixtures"
CLI = "/usr/local/bin/lurker"
ENVIRONMENT = {"HOME": "/root", "PATH": "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
               "LC_ALL": "C", "TZ": "UTC"}
SCRIPTS = ("freebsd-platform/test-freebsd-ufs2-pefs.py", "bsd-readers/test-filesystem-cli.py",
           "bsd-readers/native_mount_snapshot.py")
PDF_BYTES, PDF_SHA256 = BITCOIN["bytes"], BITCOIN["sha256"]


def read_pefs_request(request):
    if (not isinstance(request, dict) or set(request) !=
            {"owner", "transaction", "credential", "product_commit", "tools", "tools_sha256", "cli_sha256", "pdf", "action"}
            or request["action"] not in ("run", "retire") or request["credential"] not in ("password", "keyfile")):
        raise ValueError("PEFS requires one original assigned case and action")
    for name, length in (("transaction", 32), ("product_commit", 40), ("tools_sha256", 64), ("cli_sha256", 64)):
        if not isinstance(request[name], str) or re.fullmatch(f"[0-9a-f]{{{length}}}", request[name]) is None:
            raise ValueError("PEFS request changed a frozen identity")
    return guard_owner(request["owner"])


def stage_pefs_inputs(directory, request):
    if hash_file(root_path(CLI, single=True)) != request["cli_sha256"]:
        raise ValueError("installed PEFS CLI differs from the native package record")
    program = bounded_regular_file(request["tools"], 16 * 1024**2)
    if hashlib.sha256(program).hexdigest() != request["tools_sha256"]:
        raise ValueError("PEFS tools differ from the frozen suite archive")
    payload = bounded_regular_file(request["pdf"], PDF_BYTES)
    if len(payload) != PDF_BYTES or hashlib.sha256(payload).hexdigest() != PDF_SHA256:
        raise ValueError("PEFS PDF differs from its fixed payload")
    with zipfile.ZipFile(io.BytesIO(program)) as archive:
        for name in SCRIPTS:
            member = archive.getinfo("lurker_lab/_assets/" + name)
            if not 0 < member.file_size <= 256 * 1024:
                raise ValueError("PEFS script exceeds its bound")
            path = directory / Path(name).name
            path.write_bytes(archive.read(member))
            path.chmod(0o444)
    path = directory / "bitcoin.pdf"
    path.write_bytes(payload)
    path.chmod(0o444)
    scratch = directory / "scratch"
    scratch.mkdir()
    scratch.chmod(0o755)
    return scratch


def pefs_receipt(scratch):
    cases = list(root_path(scratch, directory=True).iterdir())
    if len(cases) != 1 or re.fullmatch(r"pefs-ufs2-[a-z0-9_]{8}", cases[0].name) is None:
        raise ValueError("PEFS result does not identify exactly one owned scratch case")
    return cases[0], load_json(bounded_regular_file(root_path(cases[0] / "result.json", single=True), 65536))


def project_pefs_facts(path, credential):
    record = load_json(bounded_regular_file(root_path(path / (credential + ".json"), single=True), 65536))
    names = ("os", "commit", "binary_sha256", "status", "backend", "filesystem", "credential", "sudo_cli",
             "input_sha256", "write_sha256", "append_sha256", "verify_sha256", "initial_root_metadata",
             "pefs_metadata_preserved_after_close", "mount_remaining")
    return {name: record[name] for name in names if name in record} | {
        "commands": [{name: command.get(name) for name in ("action", "exit_code", "timed_out", "prompts")}
                     for command in record["cases"]],
    }


def administer_pefs(request):
    owner = read_pefs_request(request)
    root = root_directory(PEFS_ROOT, mode=0o755)
    directory = root / request["transaction"]
    claim = {key: value for key, value in request.items() if key != "action"}
    if request["action"] == "run":
        directory.mkdir()
        directory.chmod(0o755)
        (directory / "claim.json").write_text(json.dumps(claim, sort_keys=True))
        scratch = stage_pefs_inputs(directory, request)
        script = root_path(directory / Path(SCRIPTS[0]).name, single=True)
        command = [sys.executable, "-I", "-S", "-B", str(script), "--root", str(scratch),
                   "--login", pwd.getpwuid(owner["uid"]).pw_name, "--commit", request["product_commit"],
                   "--pdf", str(directory / "bitcoin.pdf"), "--credential", request["credential"]]
        result = subprocess.run(command, cwd=directory, env=ENVIRONMENT, stdin=subprocess.DEVNULL, capture_output=True)
        try:
            path, receipt = pefs_receipt(scratch)
        except (OSError, ValueError, KeyError, TypeError):
            return {"status": "uncertain", "exit": result.returncode}
        try:
            facts = project_pefs_facts(path, request["credential"])
        except (OSError, ValueError, KeyError, TypeError):
            facts = {}
        return {"status": "observed", "exit": result.returncode, "receipt_status": receipt["status"],
                "backing_format": receipt.get("backing_format"), "module_kernel": receipt.get("pefs_module_kernel"),
                "resources_restored": receipt.get("resources_restored"), "facts": facts}

    if load_json(root_path(directory / "claim.json", single=True).read_bytes()) != claim:
        raise ValueError("PEFS retirement requires the original fixture claim")
    _, receipt = pefs_receipt(directory / "scratch")
    if receipt.get("resources_restored") is not True or not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError("PEFS retirement requires native release and descriptor-relative removal")
    for command in (("/sbin/mount", "-p"), ("/sbin/mdconfig", "-lv")):
        inventory = subprocess.check_output(command, env=ENVIRONMENT, timeout=30).decode()
        if str(directory) + "/" in inventory:
            raise ValueError("PEFS retirement still has a mounted directory or attached backing")
    shutil.rmtree(root_path(directory, directory=True))
    guard_owner(owner)
    return {"status": "removed", "removed": not directory.exists()}


def administrator_pefs_source():
    header = "import hashlib,io,json,os,pwd,re,shutil,stat,subprocess,sys,zipfile\nfrom pathlib import Path\n"
    constants = {"PEFS_ROOT": PEFS_ROOT, "CLI": CLI, "SCRIPTS": SCRIPTS, "ENVIRONMENT": ENVIRONMENT,
                 "PDF_BYTES": PDF_BYTES, "PDF_SHA256": PDF_SHA256}
    functions = (unique_object, reject_constant, load_json, root_path, root_directory, boot_fields, boot_matches,
                 guard_owner, bounded_regular_file, hash_file, read_pefs_request, stage_pefs_inputs, pefs_receipt,
                 project_pefs_facts, administer_pefs)
    return (header + "".join(f"{name} = {value!r}\n" for name, value in constants.items())
            + "\n".join(inspect.getsource(function) for function in functions)
            + "\nos.umask(0o077)\n"
            + "packet = sys.stdin.buffer.read(16385)\n"
            + "if len(packet) > 16384: raise ValueError('PEFS request exceeds its bound')\n"
            + "print(json.dumps(administer_pefs(load_json(packet)), sort_keys=True))\n")
