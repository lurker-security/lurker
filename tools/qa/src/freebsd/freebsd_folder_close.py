"""Ask the installed CLI to close its own failed FreeBSD folder mount."""

import os
from pathlib import Path
import stat
import subprocess

from lurker_lab.common.records import sha256_file
from ..directories.directory_preferences import case_sessions
from ..directories.session_program import session_program


def close_failed_mount(request):
    import pwd
    import re

    backend = request["backend"]
    cli = Path("/usr/local/bin/lurker")
    source, point = Path(request["source"]), Path(request["point"])
    uid = os.getuid()
    info = source.lstat()
    if (backend not in {"cryfs", "cryptomator"} or uid == 0 or uid != request["uid"] or source.resolve(strict=True) != source
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_dev != request["device"]
            or point.parent.resolve(strict=True) != point.parent or point.parent.stat().st_uid != uid
            or cli.resolve(strict=True) != cli or cli.stat().st_uid != 0 or cli.stat().st_mode & 0o022
            or sha256_file(cli) != request["sha256"]):
        raise ValueError("The login, CLI or original vault directory changed.")

    def mounts():
        rows = subprocess.check_output(["/sbin/mount"], text=True).splitlines()
        return [line for line in rows if f" on {point} (" in line or line.startswith(f"cryfs@{source} on ")]

    def require_exit(pids):
        if len(pids) != 2 or len(set(pids)) != 2:
            raise ValueError("Expected both CryFS process IDs.")
        for pid in pids:
            if type(pid) is not int or pid <= 1:
                raise ValueError("The CryFS process ID is invalid.")
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                continue
            raise ValueError("A CryFS process ID is still in use.")

    records = case_sessions(source, point)
    underlay = None
    if "profile" in request:
        # This read-only metadata check starts CryFS directly. It has no CLI session.
        user = pwd.getpwuid(uid).pw_name
        row = f"cryfs@{source} on {point} (fusefs.cryfs, nosuid, read-only, mounted by {user})"
        if (backend != "cryfs" or records or point.name != "mount" or point.parent.name != "payload"
                or mounts() != [row]):
            raise ValueError("The original read-only CryFS profile mount changed.")
        require_exit(request["profile"])
        subprocess.run(["/sbin/umount", str(point)], check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elif records:
        session, = records
        identity = session["mount_identity"]
        if (session["backend"] != backend or session["source"] != str(source) or session["mountpoint"] != str(point)
                or session["readonly"] is not False or session.get("fence") is not None
                or session["source_identity"] != dict(device=info.st_dev, inode=info.st_ino)):
            raise ValueError("The original folder session changed.")
        if backend == "cryfs":
            if (not identity.startswith(f"cryfs@{source} on {point} (fusefs.cryfs,") or mounts() != [identity]):
                raise ValueError("The original CryFS mount changed.")
            require_exit([session[name]["pid"] for name in ("process", "supervisor")])
        else:
            # Managed startup can fail before the CLI records a mount identity.
            # The installed CLI authenticates the close and checks both processes.
            underlay = session["managed_underlay"]
            suffix = f" on {point} (fusefs, nosuid, mounted by {pwd.getpwuid(uid).pw_name})"
            rows = mounts()
            if (session["schema"] != 2 or session["managed"]["protocol"] != 1 or identity is not None
                    or session["mounted_directory"] is not None or not session["process"] or not session["supervisor"]
                    or underlay["device"] != point.parent.stat().st_dev or not underlay["inode"]
                    or len(rows) != 1 or not rows[0].endswith(suffix)
                    or not re.fullmatch("lurker-cryptomator-[0-9a-f]{32}", rows[0].removesuffix(suffix))):
                raise ValueError("The managed Cryptomator session or mount changed.")
        subprocess.run([str(cli), "unmount", "--method", backend, str(source)], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if mounts() or case_sessions(source, point) or point.lstat().st_uid != uid:
        raise ValueError("The test mount or session remains.")
    restored = point.lstat()
    if "profile" in request and (restored.st_mode != 0o40700 or any(point.iterdir())):
        raise ValueError("The private CryFS profile directory was not restored.")
    if underlay and (not stat.S_ISDIR(restored.st_mode)
                     or underlay != dict(device=restored.st_dev, inode=restored.st_ino)):
        raise ValueError("The original mount directory was not restored.")
    return {"closed": True, "source": str(source)}


def close_program():
    return session_program(close_failed_mount)
