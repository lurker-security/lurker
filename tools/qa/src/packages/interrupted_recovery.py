"""Restore the original installation after a stopped CLI case and a boot change."""

from hashlib import sha256
from inspect import getsource
from pathlib import Path

from lurker_lab.common.dragonfly_mapper import LOAD as LOAD_DRAGONFLY_MAPPER
from lurker_lab.common.records import atomic_json, read_json
from ..bsd.interrupted_fixture import retirement_program
from ..classification import case_path
from ..collection import collection_lock
from ..macos.macos_guard import case_directory
from .after_boot import after_boot_action, native_python
from .retained_host import RetainedHost, run


def needs_boot_recovery(root, host):
    state = root / "launch" / host / "state.json"
    if not (root / "launch/abort.json").is_file() or not state.is_file():
        return False
    return host == "macos" or read_json(state)["status"] == "stopped"


def installation(target):
    host, bundle = target.identity.host_id, target.bundle
    key, = [r["key"] for r in target.plan["plan"] if r["host"] == host and r["id"] == "B05"]
    transaction = sha256((target.sha + "/" + key).encode()).hexdigest()[:32]
    case = bundle.json(case_path(key))

    def evidence(label):
        path = "evidence/" + Path(case_path(key)).stem + "-" + label + ".json"
        if path not in case["evidence"]:
            raise ValueError("The installation receipt lacks a required observation.")
        return bundle.json(path)

    package = evidence("package-inventory")
    mode = evidence("installation-mode")
    observed = evidence("package-install-observation")
    command = evidence("package-install-command")
    if (case["status"] != "PASS" or case["plan_sha256"] != target.sha or case["artifact_sha256"] != package["sha256"]
            or mode != {"mode": "install-supplied-package", "sha256": package["sha256"]}
            or observed["transaction"] != transaction or observed["action"] != "install" or observed["exit"] != 0
            or observed["files"]["bytes_match"] is not True or observed["files"]["admin_owned"] is not True
            or observed["initial_restored"] is not False or command["argv"][:2] != [target.identity.sudo, "-n"]):
        raise ValueError("The interrupted package was not installed by this round.")
    return transaction, package, native_python(host, command["argv"][2])


def verify_case(target, transaction):
    bundle, host = target.bundle, target.identity.host_id
    retained = set(bundle.json("host.json")["retained"])
    if host == "macos":
        key = "macos/R03/cryfs/apfs/backing/file-backed-dir/login-user/cli/passphrase/none/default"
        final, = [r["key"] for r in target.plan["plan"] if r["host"] == host and r["id"] == "B06"]
        case = bundle.json(case_path(key))
        if (case["status"] != "FAIL" or case["steps"][-1]["id"] != "fault-session-removed"
                or case["steps"][-1]["status"] != "FAIL" or bundle.json(case_path(final))["status"] != "FAIL"):
            raise ValueError("The Mac image does not belong to the interrupted CryFS case.")
        retained.remove("native-process-ownership")
        retained.remove(Path(case_path(final)).stem)
    else:
        key = bundle.json("evidence/interruption.json")["current"]["key"]
    stem = Path(case_path(key)).stem
    parts = key.split("/")
    if (parts[0] != host or parts[7] != "cli" or parts[5] not in {"file", "file-backed-dir"}
            or retained != {stem, "package-" + transaction}):
        raise ValueError("The interrupted case has other retained resources.")
    if host in {"openbsd", "dragonflybsd"}:
        fixture = sha256((target.sha + "/" + key).encode()).hexdigest()[:32]
        record = bundle.json("evidence/" + stem + "-storage-cleanup.json")
        if record["transaction"] != fixture or record["retired"] or record["clean"]:
            raise ValueError("The BSD fixture differs from the stopped case.")
        return fixture
    if host != "macos":
        if (parts[6] != "login-user" or parts[1] != "V01"
                or bundle.json("evidence/" + stem + "-cleanup-closed.json")["valid"] is not True):
            raise ValueError("The original CLI cleanup observation is missing.")
    return None


def closed_job(job, system):
    import os
    from pathlib import Path
    import plistlib
    import subprocess

    path = case_directory(job)
    if system == "Darwin":
        images = plistlib.loads(subprocess.check_output(["/usr/bin/hdiutil", "info", "-plist"], timeout=45))
        for image in images["images"]:
            if path in Path(image["image-path"]).resolve().parents:
                raise ValueError("The original Mac image is still attached.")
        mounts = subprocess.check_output(["/sbin/mount"], timeout=30)
    elif system == "Linux":
        mounts = Path("/proc/self/mountinfo").read_bytes()
        for entry in Path("/sys/block").glob("loop*/loop/backing_file"):
            if os.fsencode(path) in entry.read_bytes():
                raise ValueError("The original image still has a loop device.")
    else:
        mounts = subprocess.check_output(["/sbin/mount"], timeout=30)
    return bool(mounts) and all(os.fsencode(p) not in mounts for p in (path, job))


def recover_interrupted(root, site, host):
    with collection_lock(root / "launch"):
        target = RetainedHost(root, site, host, after_boot=True)
        transaction, package, python = installation(target)
        fixture = verify_case(target, transaction)
        with target.restore(transaction) as pending:
            if pending:
                check = ("import json,sys\n" + getsource(case_directory) + "\n" + getsource(closed_job)
                         + "\nprint(json.dumps(closed_job(**json.load(sys.stdin))))")
                if run(target, python, check, dict(job=str(target.job), system=target.identity.system)) is not True:
                    raise ValueError("The original job still has a mount.")
                after_boot_action(target, python, transaction, package, "probe")
                if fixture:
                    if host == "dragonflybsd":
                        target.transport.run([target.identity.sudo, "-n", "--", "/bin/sh", "-c",
                                              LOAD_DRAGONFLY_MAPPER, "lurker-lab-dragonfly-mapper"])
                    request = dict(lock=target.owner, transaction=fixture, boot=target.identity.boot,
                                   release=target.identity.release)
                    proof = run(target, python, retirement_program(host), request, admin=True, timeout=300)
                    if proof != dict(transaction=fixture, retired=True):
                        raise ValueError("The original BSD file fixture is still present.")
                    atomic_json(target.output / "retired-image.json", proof)
                after_boot_action(target, python, transaction, package, "restore")
        return target.result
