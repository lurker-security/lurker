"""Check installed OpenBSD CryFS authorization in a new temporary vault."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import tempfile
from lurker_lab.common.scratch import qa_workspace


HELPER = Path("/usr/local/bin/lurker-helper")
SUDO = "/usr/local/bin/sudo"
PAYLOAD = b"Lurker OpenBSD CryFS authorization check.\n"
ENVIRONMENT = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin", "LC_ALL": "C", "TZ": "UTC"}
FOREIGN_READ = """
import os
from pathlib import Path
import sys

uid, public, target = sys.argv[1:]
if os.getuid() != int(uid) or os.geteuid() != int(uid):
    raise SystemExit(1)
data = Path(public).read_bytes()
try:
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
except PermissionError:
    sys.stdout.buffer.write(data)
else:
    os.close(fd)
    raise SystemExit(1)
"""


def run(argv, credentials=None):
    result = subprocess.run([str(value) for value in argv], input=credentials,
                            stdin=subprocess.DEVNULL if credentials is None else None,
                            capture_output=True, timeout=180, env=ENVIRONMENT)
    if result.returncode or result.stderr or len(result.stdout) > 65536:
        raise ValueError(f"{Path(argv[0]).name} failed or produced unexpected output")
    return result.stdout


def helper(action, request=None):
    control = None if request is None else json.dumps(request).encode("utf-8")
    result = json.loads(run([HELPER, action], control))
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise ValueError(f"Installed helper refused {action}")
    return result


def trusted_helper():
    if HELPER.resolve(strict=True) != HELPER:
        raise ValueError("Installed helper must have its canonical native package path")
    for path in (HELPER, *HELPER.parents):
        observed = path.stat()
        if observed.st_uid != 0 or observed.st_mode & 0o022:
            raise ValueError("Installed helper and its parents must be administrator controlled")
    if not HELPER.is_file() or not os.access(HELPER, os.X_OK):
        raise ValueError("Installed helper is not executable")
    with HELPER.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def private_registry(row, uid):
    registry = Path(row["mapper_path"])
    if (registry.parent != Path(f"/var/run/lurker-run/0/folders-{uid}")
            or not re.fullmatch(r"session-[0-9]+-[0-9]+", registry.name)):
        raise ValueError("Helper listing does not identify the caller's private native session")
    return registry


def owned_listing(source, mountpoint):
    rows = helper("list-native")["volumes"]
    scoped = [row for row in rows if row["source_path"] == str(source) or row["mountpoint"] == str(mountpoint)]
    for row in scoped:
        private_registry(row, os.getuid())
        if (row["source_path"] != str(source) or row["mountpoint"] != str(mountpoint)
                or row["method"] != "cryfs" or row["backend"] != "cryfs" or row["filesystem_type"] != "cryfs"
                or row["privilege_mode"] != "privileged" or row["readonly"] is not False or row["suspended"] is not False):
            raise ValueError("An unrelated native listing overlaps the fixture")
    return scoped


def confined_engine(output, pid, uid):
    """Require the accounting name and locked unveil flag for the caller's worker."""
    fields = output.decode("ascii").split()
    if (len(fields) != 4 or fields[:2] != [str(pid), str(uid)] or fields[3] != "cryfs"
            or re.fullmatch(r"[DIRS][<>NXEVKs+pcU]*(?:/[0-9]+)?", fields[2]) is None or "U" not in fields[2]):
        raise ValueError("The identified CryFS process does not show locked native unveil")
    return {"pid": pid, "uid": uid, "state": fields[2], "name": fields[3], "unveil_locked": True}


def engine_observation(row, source, mountpoint, uid):
    registry = private_registry(row, uid)
    argv = [SUDO, "-n", "/bin/cat", registry / "session.json"]
    raw = run(argv)
    record = json.loads(raw)
    if (record.get("source") != str(source) or record.get("mountpoint") != str(mountpoint)
            or record.get("backend") != "cryfs" or not record.get("mount_identity")):
        raise ValueError("Native session does not identify the mounted fixture")
    pid = record["process"]["pid"]
    if type(pid) is not int or pid <= 0:
        raise ValueError("Native session does not identify a worker process")
    fields = run(["/bin/ps", "-p", str(pid), "-o", "pid=,uid=,state=,comm="])
    observation = confined_engine(fields, pid, uid)
    if run(argv) != raw:
        raise ValueError("Native session changed during process observation")
    return observation


def foreign_access(directory, target):
    foreign = pwd.getpwnam("nobody").pw_uid
    if foreign in {0, os.getuid()}:
        raise ValueError("The native nobody account must differ from the invoking account")
    public = directory / "public.txt"
    public.write_bytes(PAYLOAD)
    public.chmod(0o644)
    # Require an actual open to fail after a successful read beside the mount.
    command = shlex.join(["/usr/local/bin/python3", "-I", "-S", "-B", "-c", FOREIGN_READ,
                          str(foreign), str(public), str(target)])
    if run([SUDO, "-n", "/usr/bin/su", "-m", "nobody", "-c", command]) != PAYLOAD:
        raise ValueError("The unrelated account did not prove denied plaintext access")
    return {"uid": foreign, "public_read_passed": True, "plaintext_read_denied": True}


def exercise(directory, commit, helper_sha256):
    uid, gid = os.getuid(), os.getgid()
    source, mountpoint = (directory / name for name in ("vault", "mounted"))
    secret = secrets.token_urlsafe(32)
    common = {"volume_type": "cryfs", "privilege_mode": "privileged", "passphrase": secret}
    close = {"action": "unmount", "volume_type": "cryfs", "privilege_mode": "privileged", "target": str(mountpoint)}
    report = {"commit": commit, "helper_sha256": helper_sha256, "fixture": str(directory),
              "status": "failed", "cleanup": "retained"}
    original = None
    uncertain = False
    try:
        helper("run", common | {"action": "create", "target": str(source), "source_kind": "directory",
                                 "force": False, "size_gb": None, "cipher": "aes"})
        info = source.lstat()
        if (info.st_uid, info.st_gid, info.st_mode) != (uid, gid, stat.S_IFDIR | 0o700):
            raise ValueError("The published private CryFS vault is not owned by the invoking user")
        report["vault"] = {"uid": uid, "gid": gid, "mode": "0700"}
        helper("run", common | {"action": "mount", "source": str(source), "mountpoint": str(mountpoint), "tag": None})
        rows = owned_listing(source, mountpoint)
        if len(rows) != 1 or not os.path.ismount(mountpoint):
            raise ValueError("The invoking user cannot list exactly one live native CryFS mount")
        original = rows[0]
        report["engine"] = engine_observation(original, source, mountpoint, uid)
        target = mountpoint / "payload.txt"
        with target.open("xb") as stream:
            stream.write(PAYLOAD)
        target.chmod(0o644)
        if target.read_bytes() != PAYLOAD:
            raise ValueError("The invoking user could not read the test payload")
        report["access"] = foreign_access(directory, target)
        report["status"] = "passed"
    except subprocess.TimeoutExpired as error:
        uncertain = True
        report["error"] = type(error).__name__ + ": " + str(error)
    except (OSError, ValueError, KeyError, TypeError) as error:
        report["error"] = type(error).__name__ + ": " + str(error)
    finally:
        if not uncertain:
            try:
                rows = owned_listing(source, mountpoint)
                if original is not None:
                    if rows != [original] or not os.path.ismount(mountpoint):
                        raise ValueError("The original CryFS session changed before close")
                    helper("run", close | {"tag": None})
                if os.path.ismount(mountpoint) or owned_listing(source, mountpoint):
                    raise ValueError("The fixture remains in the native mount or session inventory")
                report["cleanup"] = "closed-fixture-kept"
                if report["status"] == "passed":
                    shutil.rmtree(directory)
                    report["cleanup"] = "closed-fixture-removed"
            except (OSError, ValueError, subprocess.TimeoutExpired, KeyError, TypeError) as error:
                report["status"] = "failed"
                report["cleanup_error"] = type(error).__name__ + ": " + str(error)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--helper-sha256", required=True)
    args = parser.parse_args()
    if platform.system() != "OpenBSD" or os.getuid() == 0 or os.getuid() != os.geteuid():
        parser.error("Use an assigned OpenBSD test host and its ordinary SSH login account")
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("Use the installed package's full source commit")
    try:
        helper_sha256 = trusted_helper()
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if helper_sha256 != args.helper_sha256:
        parser.error("Installed helper differs from the recorded package")
    os.umask(0o077)
    directory = Path(tempfile.mkdtemp(dir=qa_workspace(), prefix="lurker-cryfs-auth-"))
    directory.chmod(0o755)
    report = exercise(directory, args.commit, helper_sha256)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
