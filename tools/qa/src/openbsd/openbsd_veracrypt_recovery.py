"""Close the original OpenBSD VeraCrypt file after a failed mount or duplicate check."""

from inspect import getsource
from pathlib import Path
import re

from lurker_lab.common.records import atomic_json, load_json
from ..bsd.bsd_veracrypt_evidence import (UNTRACKED, bsd_veracrypt_mount, native_session_listing,
                                         session_query, session_result)
from ..bsd.bsd_veracrypt_filesystem import administrator_openbsd_veracrypt_provider_source, administrator_openbsd_veracrypt_source
from ..bsd.bsd_veracrypt_lifecycle import bsd_veracrypt_lifecycle_recipe
from ..bsd.bsd_veracrypt_profile import ENGINE
from ..bsd.bsd_veracrypt_refusal import bsd_veracrypt_refusal_recipe
from ..packages.retained_host import run
from ..storage.veracrypt_listing import veracrypt_listing
from .openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS


CLI = "/usr/local/bin/lurker"


def exchange_inputs(target, case, work, evidence):
    _, code, _, filesystem, *_ = case["key"].split("/")
    extra = {}
    opened = evidence(code, "write-terminal")
    source, point = str(work / "payload/image"), opened["argv"][-1]
    steps = case["steps"]
    resources = evidence(code, "retained-resources")["resources"]
    if code == "V05":
        recipe = bsd_veracrypt_refusal_recipe("openbsd", code)
        failed = "duplicate-hardlink-terminal-protocol"
        terminal = evidence(code, "duplicate-hardlink-terminal")
        operation = work / "duplicate-hardlink"
        expected = [dict(terminal[role], kind=kind, reason="protocol", operation=str(operation))
                    for role, kind in (("guardian", "terminal-guardian"), ("process", "process"))]
        args = [*opened["argv"][:-2], str(work / "payload/duplicate-source"), str(Path(point).with_name("duplicate-mount"))]
        if (terminal["argv"] != args or terminal["log"] != str(operation / "observed.log")
                or terminal["status"] != "protocol-error" or terminal["protocol_error"] != "authorization-prompt"
                or terminal["prompts"] != 0 or terminal["diagnostics"] != {"native-session-held": True}
                or terminal["exit"] is not None or terminal["retained"] is not True
                or evidence(code, "native-veracrypt-cleanup") != {"clean": False, "problem": "retained-command"}):
            raise ValueError("The failed hard link refusal changed.")
        extra = dict(terminal=terminal, filesystem_id=evidence(code, "write-native-filesystem"))
    elif code == "V01" and filesystem in OPENBSD_EXCHANGE_TOOLS:
        recipe = bsd_veracrypt_lifecycle_recipe("openbsd", filesystem=filesystem)
        failed = "write-original-" + filesystem + "-mount"
        expected = [dict(kind="bsd-veracrypt-test-image", operation=source, reason="protocol")]
    else:
        raise ValueError("Expected a retained OpenBSD VeraCrypt file.")
    if (case["key"] != recipe["key"] or case["cleanup"] != "retained" or case["reason"] != "assertion"
            or not re.fullmatch(r"/srv/build/lurker/workspace/test/lurker-" + code.lower() + r"-[a-z0-9_]{8}/mnt", point)
            or [s["id"] for s in steps] != [s["id"] for s in recipe["assertions"][:len(steps)]]
            or steps[-1]["id"] != failed or steps[-1]["status"] != "FAIL"
            or any(s["status"] != "PASS" for s in steps[:-1])
            or opened["argv"] != [target.identity.sudo, "-n", "--", CLI, "mount", "--method", "veracrypt", source, point]
            or opened["exit"] != 0 or opened["status"] != "completed" or opened["retained"] is not False
            or resources != expected):
        raise ValueError("The failed VeraCrypt file mount differs from the assigned case.")

    def listing(label):
        # Existing reports hold a JSON array. New reports hold a single status response.
        output = target.bundle.read(f"logs/{work.name}-{label}.txt").strip()
        if output == UNTRACKED:
            return b'[]'
        return b'[' + output + b']' if output.startswith(b'{') else output

    before = evidence(code, "storage-before")
    mounted = evidence(code, "write-mounted-inventory")
    volume = bsd_veracrypt_mount("OpenBSD", before, mounted, point, openbsd_filesystem=filesystem)
    current = listing("write-mounted-sessions")
    if code == "V05":
        after = ("duplicate-before", "duplicate-source-inventory", "duplicate-original-preserved", "duplicate-original-after-inventory")
        if (any(mounted != evidence(code, name) for name in after)
                or load_json(listing("duplicate-original-after-sessions")) != load_json(current)):
            raise ValueError("The mounted file changed before the hard link refusal.")
        extra["auxiliary"] = volume["auxiliary"]
    elif mounted != evidence(code, "final-inventory"):
        raise ValueError("The exchange mount changed after the failed observation.")
    if (before != evidence(code, "created-inventory")
            or native_session_listing(listing("sessions-before")) or native_session_listing(listing("created-sessions"))
            or native_session_listing(current) != [(source, point if code == "V05" else volume["auxiliary"])]):
        raise ValueError("The original VeraCrypt mount and auxiliary session do not match.")
    session, = load_json(current)
    provider = session["mapper_path"]
    if code == "V05" and (provider != volume["source"] or session["filesystem_type"] != "ffs"):
        raise ValueError("The original FFS provider differs from the session.")
    if (session["method"] != "veracrypt" or session["backend"] != "veracrypt-vnd" or session["readonly"] is not False
            or session["state"] != "Mounted" or not re.fullmatch(r"/dev/vnd(0|[1-9][0-9]{0,4})a", provider)):
        raise ValueError("The session does not identify an OpenBSD VeraCrypt provider.")
    files = evidence("B05", "package-inventory")["files"]
    hashes = {name: files[name.lstrip("/")]["sha256"] for name in (CLI, str(ENGINE))}
    return before, None, dict(session=session, mounted=mounted, point=point, filesystem=filesystem,
                             source=source, hashes=hashes, uid=target.identity.uid, **extra)


def verify_refusal_exit(terminal, uid):
    import json
    import os
    from pathlib import Path

    for role in ("process", "guardian"):
        pid = terminal[role]["pid"]
        if type(pid) is not int or pid <= 1:
            raise ValueError("Invalid terminal process.")
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        raise ValueError("An original process ID is still in use.")
    receipt = Path(terminal["log"]).with_name("eventual.json")
    meta = receipt.lstat()
    if (receipt.resolve(strict=True) != receipt or meta.st_mode != 0o100600 or meta.st_uid != uid
            or meta.st_nlink != 1 or meta.st_size > 4096):
        raise ValueError("The terminal exit receipt changed.")
    end = json.loads(receipt.read_bytes())
    if (end["schema"] != 1 or end["process"] != terminal["process"] or end["exit"] != 1
            or end["ended"] < terminal["ended"]):
        raise ValueError("The original CLI refusal did not finish.")


def check_files(request):
    import hashlib
    import os
    from pathlib import Path

    source = Path(request["source"])
    terminal = request.get("terminal")
    info = source.lstat()
    if (not 0 < request["uid"] == os.getuid() == os.geteuid() == info.st_uid or source.resolve(strict=True) != source
            or info.st_gid != os.getgid() or info.st_mode != 0o100600 or info.st_nlink != (2 if terminal else 1)
            or info.st_size != 512 * 1024**2):
        raise ValueError("The original private image changed.")
    if terminal:
        alias = source.with_name("duplicate-source")
        if not os.path.samestat(info, alias.lstat()):
            raise ValueError("The hard link no longer names the original image.")
        verify_refusal_exit(terminal, info.st_uid)
    for name, digest in request["hashes"].items():
        path = Path(name).resolve(strict=True)
        if any(p.stat().st_uid != 0 or p.stat().st_mode & 0o022 for p in (path, *path.parents)):
            raise ValueError("The installed command has unsafe ownership.")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("The installed command changed.")
    return dict(gid=info.st_gid, source_bytes=info.st_size)


def close_exchange(target, python, claim, observe, before):
    admin = [target.identity.sudo, "-n", "--"]
    program = "import json,sys\n" + getsource(verify_refusal_exit) + "\n" + getsource(check_files) + "\nprint(json.dumps(check_files(json.load(sys.stdin))))"
    info = run(target, python, program, claim)

    def sessions():
        result = target.transport.run(session_query(CLI, claim["source"]), check=False)
        return session_result(claim["source"], result.returncode, result.stdout + result.stderr)

    current = observe()
    if current == before and sessions() == []:
        return
    session = claim["session"]
    if current != claim["mounted"] or sessions() != [session]:
        raise ValueError("The original OpenBSD mounts or session changed.")
    argv = [*admin, str(ENGINE), "--text", "--list", "--verbose", "--non-interactive"]
    output = target.transport.run(argv).stdout
    row, = veracrypt_listing(0, output, allow_empty_mount=True, include_auxiliary=True)
    if (row["source"] != claim["source"] or row["device"] != session["mapper_path"][:-1] + "c"
            or row["auxiliary"] != claim.get("auxiliary", session["mountpoint"])):
        raise ValueError("The private engine does not own this image and provider.")
    request = dict(schema=1, lock=target.owner, path=claim["point"])
    if "terminal" in claim:
        program = administrator_openbsd_veracrypt_source("ufs2")
        proof = run(target, python, program, request | dict(source=session["mapper_path"]), admin=True)
        matches = {key: proof[key] for key in ("filesystem", "id")} == claim["filesystem_id"] and proof["filesystem"] == "ufs2"
    else:
        program = administrator_openbsd_veracrypt_provider_source(claim["filesystem"])
        request.update(provider=session["mapper_path"], auxiliary=session["mountpoint"], **info)
        proof = run(target, python, program, request, admin=True)
        matches = proof["filesystem"]["filesystem"] == claim["filesystem"]
    if not matches or sessions() != [session] or target.lock.inspect() != target.owner:
        raise ValueError("The test mount or machine owner changed.")
    atomic_json(target.output / "verified-provider.json", proof)
    result = target.transport.run([*admin, CLI, "close", "--method", "veracrypt", claim["source"]],
                                  timeout=420, check=False)
    if result.returncode or sessions() != []:
        raise ValueError("The normal OpenBSD VeraCrypt close did not release the original session.")
