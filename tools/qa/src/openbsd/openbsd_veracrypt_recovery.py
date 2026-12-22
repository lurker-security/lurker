"""Close only a proven OpenBSD V01 file after an incorrect session listing."""

from inspect import getsource
from pathlib import Path
import re

from lurker_lab.common.records import atomic_json, load_json
from ..bsd.bsd_veracrypt_evidence import bsd_veracrypt_mount, native_session_listing
from ..bsd.bsd_veracrypt_filesystem import administrator_openbsd_veracrypt_provider_source
from ..bsd.bsd_veracrypt_lifecycle import bsd_veracrypt_lifecycle_recipe
from ..bsd.bsd_veracrypt_profile import ENGINE
from ..packages.retained_host import run
from ..storage.veracrypt_listing import veracrypt_listing
from .openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS


CLI = "/usr/local/bin/lurker"


def exchange_inputs(target, case, work, evidence):
    filesystem = case["key"].split("/")[3]
    if filesystem not in OPENBSD_EXCHANGE_TOOLS:
        raise ValueError("Expected an OpenBSD exchange filesystem.")
    recipe = bsd_veracrypt_lifecycle_recipe("openbsd", filesystem=filesystem)
    opened = evidence("V01", "write-terminal")
    source, point = str(work / "payload/image"), opened["argv"][-1]
    steps = case["steps"]
    resources = evidence("V01", "retained-resources")["resources"]
    if (case["key"] != recipe["key"] or case["cleanup"] != "retained" or case["reason"] != "assertion"
            or not re.fullmatch(r"/tmp/lurker/lurker-v01-[a-z0-9_]{8}/mnt", point)
            or [s["id"] for s in steps] != [s["id"] for s in recipe["assertions"][:len(steps)]]
            or steps[-1]["id"] != "write-original-" + filesystem + "-mount" or steps[-1]["status"] != "FAIL"
            or any(s["status"] != "PASS" for s in steps[:-1])
            or opened["argv"] != [target.identity.sudo, "-n", "--", CLI, "mount", "--method", "veracrypt", source, point]
            or opened["exit"] != 0 or opened["status"] != "completed" or opened["retained"] is not False
            or resources != [dict(kind="bsd-veracrypt-test-image", operation=source, reason="protocol")]):
        raise ValueError("The failed VeraCrypt file mount differs from the assigned case.")

    def listing(label):
        return target.bundle.read(f"logs/{work.name}-{label}.txt")

    before = evidence("V01", "storage-before")
    mounted = evidence("V01", "write-mounted-inventory")
    volume = bsd_veracrypt_mount("OpenBSD", before, mounted, point, openbsd_filesystem=filesystem)
    current = listing("write-mounted-sessions")
    if (before != evidence("V01", "created-inventory") or mounted != evidence("V01", "final-inventory")
            or native_session_listing(listing("sessions-before")) or native_session_listing(listing("created-sessions"))
            or native_session_listing(current) != [(source, volume["auxiliary"])]):
        raise ValueError("The original VeraCrypt mount and auxiliary session do not match.")
    session, = load_json(current)
    provider = session["mapper_path"]
    if (session["method"] != "veracrypt" or session["backend"] != "veracrypt-vnd" or session["readonly"] is not False
            or session["state"] != "Mounted" or not re.fullmatch(r"/dev/vnd(0|[1-9][0-9]{0,4})a", provider)):
        raise ValueError("The session does not identify an OpenBSD VeraCrypt provider.")
    files = evidence("B05", "package-inventory")["files"]
    hashes = {name: files[name.lstrip("/")]["sha256"] for name in (CLI, str(ENGINE))}
    return before, None, dict(session=session, mounted=mounted, point=point, filesystem=filesystem,
                             source=source, hashes=hashes, uid=target.identity.uid)


def check_files(request):
    import hashlib
    import os
    from pathlib import Path

    source = Path(request["source"])
    info = source.lstat()
    if (not 0 < request["uid"] == os.getuid() == os.geteuid() == info.st_uid or source.resolve(strict=True) != source
            or info.st_gid != os.getgid() or info.st_mode != 0o100600 or info.st_nlink != 1 or info.st_size != 512 * 1024**2):
        raise ValueError("The original private image changed.")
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
    program = "import json,sys\n" + getsource(check_files) + "\nprint(json.dumps(check_files(json.load(sys.stdin))))"
    info = run(target, python, program, claim)

    def sessions():
        return load_json(target.transport.run([CLI, "session", "--json", "--color=never"]).stdout)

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
            or row["auxiliary"] != session["mountpoint"]):
        raise ValueError("The private engine does not own this image and provider.")
    program = administrator_openbsd_veracrypt_provider_source(claim["filesystem"])
    request = dict(schema=1, lock=target.owner, path=claim["point"], provider=session["mapper_path"],
                   auxiliary=session["mountpoint"], **info)
    proof = run(target, python, program, request, admin=True)
    if (proof["filesystem"]["filesystem"] != claim["filesystem"] or sessions() != [session]
            or target.lock.inspect() != target.owner):
        raise ValueError("The test mount or machine owner changed.")
    atomic_json(target.output / "verified-provider.json", proof)
    result = target.transport.run([*admin, CLI, "unmount", "--method", "veracrypt", claim["source"]],
                                  timeout=420, check=False)
    if result.returncode or sessions() != []:
        raise ValueError("The normal OpenBSD VeraCrypt close did not release the original session.")
