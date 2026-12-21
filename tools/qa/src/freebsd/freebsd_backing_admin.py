"""Stage the PEFS procedure and return its native observations."""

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
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file, hash_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import BITCOIN
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, guard_owner, root_directory, root_path


CLI = "/usr/local/bin/lurker"
ENVIRONMENT = {"HOME": "/root", "PATH": "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
               "LC_ALL": "C", "TZ": "UTC"}
SCRIPTS = ("freebsd-platform/test-freebsd-ufs2-pefs.py", "bsd-readers/test-filesystem-cli.py",
           "bsd-readers/native_mount_snapshot.py")
PDF_BYTES, PDF_SHA256 = BITCOIN["bytes"], BITCOIN["sha256"]


def read_backing_request(request):
    if (not isinstance(request, dict) or set(request) !=
            {"owner", "transaction", "credential", "product_commit", "tools", "tools_sha256", "cli_sha256", "pdf", "action"}
            or request["action"] not in ("run", "retire") or request["credential"] not in ("password", "keyfile")):
        raise ValueError("FreeBSD backing requires one original assigned case and action")
    for name, length in (("transaction", 32), ("product_commit", 40), ("tools_sha256", 64), ("cli_sha256", 64)):
        if not isinstance(request[name], str) or re.fullmatch(f"[0-9a-f]{{{length}}}", request[name]) is None:
            raise ValueError("FreeBSD backing request changed a frozen identity")
    return guard_owner(request["owner"])


def stage_backing_inputs(directory, request, scripts):
    if hash_file(root_path(CLI, single=True)) != request["cli_sha256"]:
        raise ValueError("installed FreeBSD CLI differs from the native package record")
    program = bounded_regular_file(request["tools"], 16 * 1024**2)
    if hashlib.sha256(program).hexdigest() != request["tools_sha256"]:
        raise ValueError("FreeBSD backing tools differ from the frozen suite archive")
    payload = bounded_regular_file(request["pdf"], PDF_BYTES)
    if len(payload) != PDF_BYTES or hashlib.sha256(payload).hexdigest() != PDF_SHA256:
        raise ValueError("FreeBSD backing PDF differs from its fixed payload")
    with zipfile.ZipFile(io.BytesIO(program)) as archive:
        for name in scripts:
            member = archive.getinfo("lurker_lab/_assets/" + name)
            if not 0 < member.file_size <= 256 * 1024:
                raise ValueError("FreeBSD backing script exceeds its bound")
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


def backing_receipt(scratch, prefix):
    cases = list(root_path(scratch, directory=True).iterdir())
    if len(cases) != 1 or re.fullmatch(re.escape(prefix) + r"[a-z0-9_]{8}", cases[0].name) is None:
        raise ValueError("FreeBSD backing result does not identify exactly one owned scratch case")
    return cases[0], load_json(bounded_regular_file(root_path(cases[0] / "result.json", single=True), 65536))


def project_backing_facts(path):
    record = load_json(bounded_regular_file(root_path(path, single=True), 65536))
    names = ("os", "commit", "binary_sha256", "status", "backend", "filesystem", "credential", "sudo_cli",
             "input_sha256", "write_sha256", "append_sha256", "verify_sha256", "initial_root_metadata",
             "pefs_create_profile", "pefs_metadata_preserved_after_close", "mount_remaining")
    return {name: record[name] for name in names if name in record} | {
        "commands": [{name: command.get(name) for name in ("action", "exit_code", "timed_out", "prompts")}
                     for command in record["cases"]],
    }


def backing_result(scratch, credential):
    path, receipt = backing_receipt(scratch, "pefs-ufs2-")
    if receipt.get("case") != "V09" or receipt.get("credential") != credential:
        raise ValueError("The PEFS receipt has a different case or credential")
    observed = {name: receipt.get(name) for name in ("backing_format", "resources_restored")}
    observed["module_kernel"] = receipt.get("pefs_module_kernel")
    try:
        facts = project_backing_facts(path / (credential + ".json"))
    except (OSError, ValueError, KeyError, TypeError):
        facts = {}
    return observed | {"receipt_status": receipt["status"], "facts": facts}


def administer_backing(request):
    owner = read_backing_request(request)
    credential = request["credential"]
    root = root_directory("/var/db/lurker/lab/freebsd-pefs-fixtures", mode=0o755)
    directory = root / request["transaction"]
    claim = {key: value for key, value in request.items() if key != "action"}
    if request["action"] == "run":
        directory.mkdir()
        directory.chmod(0o755)
        (directory / "claim.json").write_text(json.dumps(claim, sort_keys=True))
        scratch = stage_backing_inputs(directory, request, SCRIPTS)
        script = root_path(directory / Path(SCRIPTS[0]).name, single=True)
        command = [sys.executable, "-I", "-S", "-B", str(script), "--root", str(scratch),
                   "--login", pwd.getpwuid(owner["uid"]).pw_name, "--commit", request["product_commit"],
                   "--pdf", str(directory / "bitcoin.pdf"), "--credential", credential]
        result = subprocess.run(command, cwd=directory, env=ENVIRONMENT, stdin=subprocess.DEVNULL, capture_output=True)
        try:
            observed = backing_result(scratch, credential)
        except (OSError, ValueError, KeyError, TypeError):
            return {"status": "uncertain", "exit": result.returncode}
        return {"status": "observed", "exit": result.returncode, **observed}

    if load_json(root_path(directory / "claim.json", single=True).read_bytes()) != claim:
        raise ValueError("FreeBSD backing retirement requires the original fixture claim")
    receipt = backing_result(directory / "scratch", credential)
    if receipt.get("resources_restored") is not True or not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError("FreeBSD backing retirement requires native release and descriptor-relative removal")
    for command in (("/sbin/mount", "-p"), ("/sbin/mdconfig", "-lv")):
        inventory = subprocess.check_output(command, env=ENVIRONMENT, timeout=30).decode()
        if str(directory) + "/" in inventory:
            raise ValueError("FreeBSD backing retirement still has a mounted directory or attached backing")
    shutil.rmtree(root_path(directory, directory=True))
    guard_owner(owner)
    return {"status": "removed", "removed": not directory.exists()}


def administrator_backing_source():
    header = "import hashlib,io,json,os,pwd,re,shutil,stat,subprocess,sys,zipfile\nfrom pathlib import Path\n"
    constants = {"CLI": CLI, "SCRIPTS": SCRIPTS, "ENVIRONMENT": ENVIRONMENT,
                 "PDF_BYTES": PDF_BYTES, "PDF_SHA256": PDF_SHA256}
    functions = (unique_object, reject_constant, load_json, root_path, root_directory, boot_fields, boot_matches,
                 guard_owner, bounded_regular_file, hash_file, read_backing_request, stage_backing_inputs, backing_receipt,
                 project_backing_facts, backing_result, administer_backing)
    return (header + "".join(f"{name} = {value!r}\n" for name, value in constants.items())
            + "\n".join(inspect.getsource(function) for function in functions)
            + "\nos.umask(0o077)\n"
            + "packet = sys.stdin.buffer.read(16385)\n"
            + "if len(packet) > 16384: raise ValueError('FreeBSD backing request exceeds its bound')\n"
            + "print(json.dumps(administer_backing(load_json(packet)), sort_keys=True))\n")
