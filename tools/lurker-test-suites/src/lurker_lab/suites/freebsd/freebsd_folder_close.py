"""Ask the installed CLI to close its own failed FreeBSD folder mount."""

import os
from pathlib import Path
import stat
import subprocess

from lurker_lab.common.records import sha256_file
from ..directories.directory_preferences import case_sessions
from ..directories.session_program import session_program


def retire_stopped_session(fixture, session, terminal, intent):
    """Remove only the journal of a failed startup after both processes exited."""
    import errno
    import socket
    from lurker_lab.suites.directories.worker_loss import bound_worker_session, private_session_record
    from lurker_lab.suites.storage.storage_inventory import directory_runtime

    uid = os.getuid()
    root = directory_runtime()
    binding = bound_worker_session(root, uid, fixture.vault, fixture.point, fixture.backend, fixture.cipher)
    directory = root / binding['name']
    if (terminal['argv'] != fixture.cli_argv('mount', [fixture.vault, fixture.point])
            or terminal['status'] != 'completed' or terminal['exit'] != 1 or terminal['retained'] is not False
            or terminal['protocol_valid'] is not True or terminal['terminal_eof'] is not True
            or not binding['name'].startswith(f"session-{terminal['process']['pid']}-")):
        return False
    result = private_session_record(directory / 'backend-result.json', uid)
    if (result['code'] != 1 or result['signal'] is not None or result['closed_ack'] is not False
            or private_session_record(directory / 'session.json', uid) != session):
        return False
    names = ('control.sock', 'backend-process.json', 'backend-result.json', 'session.json')
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if binding['journal'] != dict(device=info.st_dev, inode=info.st_ino) or set(os.listdir(fd)) != set(names):
            return False
        files = {name: os.stat(name, dir_fd=fd, follow_symlinks=False) for name in names}
        if any(f.st_uid != uid or f.st_nlink != 1 or f.st_mode != (0o140600 if name == 'control.sock' else 0o100600)
               for name, f in files.items()):
            return False
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(1)
            if client.connect_ex(str(directory / 'control.sock')) != errno.ECONNREFUSED:
                return False
        if (fixture.mounted() or bound_worker_session(root, uid, fixture.vault, fixture.point, fixture.backend,
                                                     fixture.cipher) != binding
                or any(fixture.adapter.process(binding[role]['pid'], fixture.probe) != {'absent': True}
                       for role in ('worker', 'monitor'))):
            return False
        if intent is not None:
            intent.mkdir(mode=0o700, exist_ok=True)
            (intent / 'retire-session').mkdir(mode=0o700)
        for name, entry in files.items():
            current = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not os.path.samestat(current, entry) or current.st_ctime_ns != entry.st_ctime_ns:
                raise ValueError('The stopped session changed')
            os.unlink(name, dir_fd=fd)
        if not os.path.samestat(directory.lstat(), info):
            raise ValueError('The stopped session directory changed')
        directory.rmdir()
    finally:
        os.close(fd)
    fixture.case.add_evidence('retired-session', dict(journal=binding['journal'], exit=1, processes=0, mounted=False))
    return True


def profile_failure(terminal):
    """Identify a failed read-only profile after the supervisor closed the terminal."""
    if (terminal.get('retained') is not False or terminal.get('terminal_eof') is not True
            or terminal.get('prompts') != 1 or type(terminal.get('exit')) is not int):
        return None
    if terminal['status'] == 'completed' and terminal['exit'] == 1 and terminal.get('protocol_valid') is True:
        return 'assertion'
    if (terminal['status'] == 'timeout' and terminal['exit'] in {-15, -9}
            and terminal.get('protocol_error') == 'deadline' and terminal.get('protocol_valid') is False):
        return 'timeout'
    return None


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
        # The PTY leader starts foreground CryFS in its process group. The
        # wrapper can exit first, leaving the filesystem worker in that group.
        try:
            os.killpg(request["profile"][1], 0)
        except ProcessLookupError:
            pass
        else:
            raise ValueError("The CryFS profile process group is still active.")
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
