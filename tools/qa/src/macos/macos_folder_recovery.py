"""Release the private Mac R03 image after FSKit has removed a failed mount."""

from inspect import getsource
from pathlib import Path

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from ..classification import case_path
from ..packages.retained_host import run


def retained_mount(case, evidence, probe):
    def original(label):
        return evidence("R03", label)

    before = original("native-before")
    backing = original("apfs-backing-created-identity")
    worker = original("fault-worker")
    binding = worker["session"]
    source, backend = binding["source"], binding["backend"]
    prefix = Path(case_path(case["key"])).stem
    close = original("fault-close-cli-command")
    if (not {"image", "underlay"} <= worker.keys() or backend not in {"cryfs", "gocryptfs", "cryptomator"}
            or case["key"] != f"macos/R03/{backend}/apfs/backing/file-backed-dir/login-user/cli/passphrase/none/default"
            or case["status"] != "FAIL" or case["cleanup"] != "retained"
            or f"evidence/{prefix}-cleanup-fault-session-command.json" in case.get("evidence", [])
            or any(s["status"] != "PASS" for s in case["steps"][:-1])
            or [(s["id"], s["status"]) for s in case["steps"][-3:]] != [
                ("fault-target-exited", "PASS"), ("fault-close-reported", "PASS"), ("fault-session-removed", "FAIL")]
            or close["status"] != "completed" or close["exit"] != 1 or close["retained"]
            or close["argv"] != [probe["path"], "unmount", "--method", backend, source]
            or not source.endswith(f"/cases/{prefix}/payload/backing/data/vault")
            or original("retained-resources")["resources"] != [
                dict(kind="macos-test-image", reason="protocol", operation=source)]
            or not before["valid"] or before != original("apfs-backing-before-attach")
            or backing != original("fault-close-backing-identity")
            or original("apfs-backing-created-topology") != original("fault-close-backing-topology")):
        raise ValueError("The retained Mac folder session differs from the failed close.")
    binary = evidence("B05", "package-inventory")["files"]["Contents/MacOS/lurker"]
    request = dict(before=before, backing=backing, binding=binding, case=prefix,
                   underlay=worker["underlay"], image=worker["image"],
                   cli=probe["path"], sha256=binary["sha256"])
    pids = probe["candidate_processes"]
    if pids != []:
        from ..schema import digest
        if (backend != "cryptomator" or binding["monitor"]["pid"] not in pids
                or binding["worker"]["pid"] in pids):
            raise ValueError("Unexpected processes still use the private Mac application.")
        request["fence"] = digest(worker["audit_sha256"][0])
    return request


def check_references(target, transaction, probe, monitor):
    from .macos_processes import app_references

    prefix = "/opt/srv/build/lurker/protected/macos-apps/" + transaction
    if probe["prefix"] != prefix or probe["path"] != prefix + "/Lurker.app/Contents/MacOS/lurker":
        raise ValueError("The Mac CLI path changed.")
    argv = [target.identity.sudo, "-n", "/usr/sbin/lsof", "-nP", "-F0pfn", "+D", prefix]
    result = target.transport.run(argv, timeout=120, check=False)
    observed = dict(exit=result.returncode, stdout=result.stdout.decode(), stderr=result.stderr.decode())
    if app_references(observed, prefix) != [monitor]:
        raise ValueError("The Mac application has other references.")


def verified_fence(request, root, point, processes):
    """Check the one Cryptomator monitor that must restore its own directory."""
    from hashlib import sha256
    import os
    from lurker_lab.common.mount_paths import mount_root_metadata
    from lurker_lab.suites.bsd.bsd_worker_loss import private_session_record

    binding = request["binding"]
    directory = root / binding["name"]
    monitor = binding["monitor"]
    token, _, argv = processes.observe(monitor["pid"], monitor, request["cli"])
    helper = Path(request["cli"]).parents[1] / "Helpers/lurker-cryptomator"
    command = [request["cli"], "--lurker-folder-supervisor", str(directory), str(helper), "mount"]
    metadata = mount_root_metadata(point.lstat())
    session = private_session_record(directory / "session.json", os.getuid())
    result = private_session_record(directory / "backend-result.json", os.getuid())
    identity = {k: metadata[k] for k in ("device", "inode")}
    if (binding["backend"] != "cryptomator" or sha256(token).hexdigest() != request["fence"]
            or argv[:-1] != command or not argv[-1].isascii() or not argv[-1].isdigit() or int(argv[-1]) < 3
            or metadata["mode"] != 0o40000 or metadata["uid"] != os.getuid()
            or session["fence"] != dict(armed=True, identity=identity, owner=os.getuid(), original_mode=0o700)
            or result["code"] is not None or result["signal"] != 9 or result["closed_ack"] is not False
            or any(os.path.lexists(directory / f"fence-restore-{k}.json") for k in ("request", "result"))
            or processes.token(monitor["pid"]) != token):
        raise ValueError("The original Mac fence or its monitor changed.")
    return metadata | {"mode": 0o40700}


def close_session(request, root, source, point, processes, *, close=None):
    import os
    import subprocess

    from lurker_lab.common.mount_paths import mount_root_metadata
    from lurker_lab.common.records import sha256_file
    from lurker_lab.suites.bsd.bsd_worker_loss import bound_worker_session
    from lurker_lab.suites.directories.directory_preferences import case_sessions
    from lurker_lab.suites.macos.macos_guard import trusted_path
    from lurker_lab.suites.macos.macos_guardian_evidence import mount_record

    def unmounted():
        table = subprocess.check_output(["/sbin/mount"], text=True)
        return mount_record(table, str(point)) is None

    binding = request["binding"]
    backend = binding["backend"]
    fenced = "fence" in request
    if (backend not in {"cryfs", "gocryptfs", "cryptomator"} or binding["source"] != str(source) or binding["mountpoint"] != str(point)
            or not unmounted() or point.resolve(strict=True) != point or not point.is_dir()
            or processes.info(binding["worker"]["pid"]) is not None
            or not fenced and (processes.info(binding["monitor"]["pid"]) is not None or any(point.iterdir()))):
        raise ValueError("The Mac worker or mount is still active or changed.")
    if not fenced and mount_root_metadata(point.lstat()) != request["underlay"]:
        raise ValueError("The Mac mount directory changed before close.")
    present = case_sessions(source, point)
    if fenced and not present:
        raise ValueError("The original fenced Mac session is missing.")
    if present:
        cipher = mount_root_metadata(source.lstat())
        if (cipher["uid"] != os.getuid() or cipher["mode"] != 0o40700
                or bound_worker_session(root, os.getuid(), source, point, backend, cipher) != binding
                or sha256_file(trusted_path(request["cli"])) != request["sha256"]):
            raise ValueError("The Mac session, ciphertext or CLI changed.")
        if fenced and verified_fence(request, root, point, processes) != request["underlay"]:
            raise ValueError("The original Mac fence directory changed.")
        argv = [request["cli"], "unmount", "--method", backend, str(source)]
        if close is None:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True)
            code, output = result.returncode, result.stderr
        else:
            code, output = close(argv)
        if code != 1 or not (b"Backend did not confirm a clean close" in output
                             or b"Backend exit result is unavailable" in output):
            raise ValueError("The CLI did not report the lost backend.")
    if (not unmounted() or processes.info(binding["monitor"]["pid"]) is not None
            or mount_root_metadata(point.lstat()) != request["underlay"] or any(point.iterdir())
            or case_sessions(source, point) or os.path.lexists(root / binding["name"])
            or os.path.lexists(root / ("failed-" + binding["name"]))):
        raise ValueError("The original Mac session remains.")


def release(request):
    import os
    import subprocess
    from types import SimpleNamespace

    from lurker_lab.common.formats.macos_images import image_inventory
    from lurker_lab.suites.directories.directory_preferences import directory_runtime
    from lurker_lab.suites.macos.macos_guard import case_directory
    from lurker_lab.suites.macos.macos_plain_apfs import MacPlainAPFSImage
    from lurker_lab.suites.macos.macos_state import disk_inventory
    from lurker_lab.suites.macos.macos_worker_identity import DarwinProcesses

    def inventory(*args, **kwargs):
        return dict(schema=1, valid=True,
                    images=image_inventory(subprocess.check_output(["/usr/bin/hdiutil", "info", "-plist"])),
                    disks=disk_inventory(subprocess.check_output(["/usr/sbin/diskutil", "list", "-plist"])))

    payload = case_directory(request["job"]) / "cases" / request["case"] / "payload"
    if payload.resolve(strict=True) != payload or payload.stat().st_uid != os.getuid():
        raise ValueError("The original private Mac case directory changed.")
    observations = {}
    lifecycle = SimpleNamespace(case=SimpleNamespace(add_evidence=observations.__setitem__),
                                before=request["before"], inventory=inventory,
                                detached=lambda *a, **kw: inventory() == request["before"],
                                # hdiutil can report successful ejection on stderr. Verify the exit and inventory.
                                native=lambda label, argv, **kw: subprocess.check_output(argv, stderr=subprocess.PIPE))
    image = MacPlainAPFSImage(lifecycle, payload)
    image.source_identity = tuple(request["image"])
    image.verify_source()
    image.original = request["backing"]
    attached = inventory() != request["before"]
    if attached:
        image.observe("recovery")
    close_session(request, directory_runtime(), image.directory / "vault",
                  payload / "plain/mount", DarwinProcesses(os.getuid()))
    if attached and not image.retire("recovery"):
        raise ValueError("The Mac APFS test image is still attached.")
    image.verify_source()
    return dict(image=str(image.source), closed=True)


def release_mount(target, root, claim):
    launch = read_json(root / "launch/macos/request.json")
    if launch["tools_sha256"] != sha256_file(root / "tools.zip"):
        raise ValueError("The original Mac worker archive changed.")
    request = claim | dict(job=str(target.job), archive=launch["tools_path"], digest=launch["tools_sha256"])
    program = """import hashlib, json, sys
from pathlib import Path
request = json.load(sys.stdin)
archive = Path(request["archive"])
if archive.is_symlink() or hashlib.sha256(archive.read_bytes()).hexdigest() != request["digest"]:
    raise ValueError("The original Mac tool archive changed.")
sys.path.insert(0, str(archive))
""" + getsource(verified_fence) + "\n" + getsource(close_session) + "\n" + getsource(release) + "\nprint(json.dumps(release(request)))"
    # Only the login worker loads the suite. The system Python runs package restoration.
    proof = run(target, launch["python"], program, request, timeout=300)
    if proof.get("closed") is not True or proof["image"] != str(Path(claim["binding"]["source"]).parents[2] / "backing.dmg"):
        raise ValueError("Mac image release is incomplete.")
    atomic_json(target.output / (claim["binding"]["backend"] + "-close.json"), proof)
    return proof["image"]
