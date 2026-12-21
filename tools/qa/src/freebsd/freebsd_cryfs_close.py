"""Ask the installed CLI to close its own unreadable FreeBSD CryFS mount."""

import inspect
import os
from pathlib import Path
import stat
import subprocess

from lurker_lab.common.records import bounded_regular_file, load_json, reject_constant, sha256_file, unique_object
from ..directories.directory_preferences import case_sessions, directory_runtime


def close_failed_mount(request):
    cli = Path("/usr/local/bin/lurker")
    source, point = Path(request["source"]), Path(request["point"])
    uid = os.getuid()
    info = source.lstat()
    if (uid == 0 or uid != request["uid"] or source.resolve(strict=True) != source
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_dev != request["device"]
            or point.parent.resolve(strict=True) != point.parent or point.parent.stat().st_uid != uid
            or cli.resolve(strict=True) != cli or cli.stat().st_uid != 0 or cli.stat().st_mode & 0o022
            or sha256_file(cli) != request["sha256"]):
        raise ValueError("The login, CLI or original CryFS directory changed.")

    def mounts():
        rows = subprocess.check_output(["/sbin/mount"], text=True).splitlines()
        return [line for line in rows if f" on {point} (" in line or line.startswith(f"cryfs@{source} on ")]

    records = case_sessions(source, point)
    if records:
        session, = records
        identity = session["mount_identity"]
        if (session["backend"] != "cryfs" or session["source"] != str(source) or session["mountpoint"] != str(point)
                or session["readonly"] is not False or session.get("fence") is not None
                or session["source_identity"] != dict(device=info.st_dev, inode=info.st_ino)
                or not identity.startswith(f"cryfs@{source} on {point} (fusefs.cryfs,")
                or mounts() != [identity]):
            raise ValueError("The original CryFS session or mount changed.")
        for name in ("process", "supervisor"):
            pid = session[name]["pid"]
            if type(pid) is not int or pid <= 1:
                raise ValueError("The CryFS process ID is invalid.")
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                continue
            raise ValueError("A CryFS process ID is still in use.")
        # The mount root can return ENXIO. The original source still identifies the session.
        subprocess.run([str(cli), "unmount", "--method", "cryfs", str(source)], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if mounts() or case_sessions(source, point) or point.lstat().st_uid != uid:
        raise ValueError("The test mount or session remains.")
    return {"closed": True, "source": str(source)}


def close_program():
    functions = (unique_object, reject_constant, load_json, bounded_regular_file, sha256_file,
                 directory_runtime, case_sessions, close_failed_mount)
    return ("import hashlib,json,os,platform,stat,subprocess,sys\nfrom pathlib import Path\n"
            + "\n".join(map(inspect.getsource, functions))
            + "\nprint(json.dumps(close_failed_mount(json.load(sys.stdin))))\n")
