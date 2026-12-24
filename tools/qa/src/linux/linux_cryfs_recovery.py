"""Verify the private Linux folder session after the first R02 mount."""

from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import sha256_file
from ..directories.directory_preferences import case_sessions


def mount_inputs(owner, case, job, evidence, package, *, mount_home=None):
    host = owner["host_id"]
    transaction = sha256((owner["token"] + case["key"]).encode()).hexdigest()[:32]
    source = f"/srv/build/lurker/protected/lab/plain-btrfs/{transaction}/backing/data/vault"
    from .fuse_mounts import home_parent
    parent = home_parent(job, mount_home) if mount_home else job / "payload"
    point = str(parent / "mount")
    cli = "/usr/lib/lurker/bin/lurker"
    python = evidence("R02", "preferences-prepare-backing-command")["argv"][3]
    backing = evidence("R02", "preferences-prepare-backing-observation")
    before = evidence("R02", "preferences-storage-before")
    mounted = evidence("R02", "first-terminal")
    processes = evidence("B06", "package-probe-observation")["candidate_processes"]
    expected = dict(kind=host + "-preferences-backing", reason="protocol", transaction=transaction)
    if (case["key"] != f"{host}/R02/cryfs/btrfs/backing/file-backed-dir/mixed/cli/passphrase/none/default"
            or case["cleanup"] != "retained" or not re.fullmatch(r"/usr/bin/python3\.[0-9]+", python)
            or backing["transaction"] != transaction or backing["status"] != "ready" or not before["valid"]
            or backing["directory"]["path"] != str(Path(source).parent) or len(set(processes)) != 2
            or case["steps"][-1]["id"] != "first-mount-identified" or any(s["status"] != "PASS" for s in case["steps"][:-1])
            or mounted["argv"] != [cli, "mount", "--method", "cryfs", source, point]
            or mounted["status"] != "completed" or mounted["exit"] != 0 or mounted["retained"]
            or evidence("R02", "retained-resources")["resources"] != [expected]):
        raise ValueError("The first Linux CryFS mount differs from the original R02 case.")
    close = dict(source=source, point=point, processes=processes, uid=owner["uid"],
                 sha256=package["files"][cli.lstrip("/")]["sha256"])
    retire = dict(schema=1, action="retire", lock=owner, transaction=transaction, close=close, backing=backing)
    return python, retire, before


def close_folder(request):
    source, point = Path(request["source"]), Path(request["point"])
    cli = Path("/usr/lib/lurker/bin/lurker")
    uid = os.getuid()
    info = source.lstat()
    if (uid == 0 or uid != request["uid"] or source.resolve(strict=True) != source
            or info.st_mode != 0o40700 or info.st_uid != uid or point.resolve(strict=True) != point
            or point.parent.stat().st_uid != uid or sha256_file(cli) != request["sha256"]
            or cli.resolve(strict=True) != cli or cli.stat().st_uid != 0 or cli.stat().st_mode & 0o022):
        raise ValueError("The Linux user, CLI or original mount paths changed.")

    def mounts():
        return [r for r in Path("/proc/self/mountinfo").read_text().splitlines() if r.split()[4] == str(point)]

    session, = case_sessions(source, point)
    root = point.lstat()
    if (session["backend"] != "cryfs" or session["source"] != str(source) or session["mountpoint"] != str(point)
            or session["readonly"] is not False or mounts() != [session["mount_identity"]]
            or session["source_identity"] != dict(device=info.st_dev, inode=info.st_ino)
            or session["mounted_directory"] != dict(device=root.st_dev, inode=root.st_ino)
            or {session[k]["pid"] for k in ("process", "supervisor")} != set(request["processes"])):
        raise ValueError("The original CryFS session or mount changed.")
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LOGNAME", "USER")}
    subprocess.run([str(cli), "unmount", "--method", "cryfs", str(point)], check=True, env=env,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if mounts() or case_sessions(source, point) or point.lstat().st_uid != uid:
        raise ValueError("The original Linux mount or session remains.")
    return {"closed": True, "source": str(source)}
