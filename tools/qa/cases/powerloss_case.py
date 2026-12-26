"""Two local phases of an external power-loss campaign. No power controls."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import signal
import subprocess
import sys
import time


def sibling(name):
    return runpy.run_path(str(Path(__file__).with_name(name)))


def workload(root, identifier):
    def acknowledge(packet):
        temporary = root / "ready.tmp"
        private_text(temporary, json.dumps(packet))
        temporary.rename(root / "ready.json")
        io["fsync_path"](root)

    # A missing event must not leave a writer running forever.
    signal.alarm(1200)
    io = sibling("powerloss_workload.py")
    private_text = sibling("test-backends.py")["private_text"]
    io["application_workload"](root / "opened", identifier, acknowledge)


def arm(root, identifier):
    ready = root / "ready.json"
    with (root / "writer.log").open("xb") as log:
        process = subprocess.Popen([sys.executable, "-ISB", str(Path(__file__).resolve()), "writer", identifier],
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
    end = time.monotonic() + 120
    while process.poll() is None and time.monotonic() < end:
        if ready.exists():
            packet = json.loads(ready.read_bytes())
            if process.poll() is None:
                return {"pid": process.pid, "ready": packet}
            break
        time.sleep(0.2)
    raise RuntimeError("writer did not remain live with durable acknowledgement")


def exercise(root, phase, identifier, cli, digest, backend, expected):
    if (phase not in {"prepare", "recover"} or backend not in {"gocryptfs", "geli", "softraid", "cgd", "luks1"}
            or (backend == "luks1" and not sys.platform.startswith("dragonfly"))):
        raise ValueError("unexpected workload phase or backend")
    if (backend == "gocryptfs") == (os.geteuid() == 0):
        raise ValueError("incorrect workload privilege")
    io = sibling("powerloss_workload.py")
    terminal = sibling("test-backends.py")
    source, mount, credential = root / "vault", root / "opened", root / "passphrase"
    report = {"phase": phase, "run": identifier, "commands": {}}

    def command(action, *args):
        if hashlib.sha256(Path(cli).read_bytes()).hexdigest() != digest:
            raise ValueError("installed executable changed")
        log = root / (phase + "-" + action + ".log")
        result = terminal["terminal"]([cli, "--color=never", action, *map(str, args)], secret, 600, log)
        report["commands"][action] = result | {"transcript": log.read_text()}
        return result["exit_code"] == 0 and not result["timed_out"]

    if phase == "prepare":
        root.mkdir(mode=0o700)
        mount.mkdir(mode=0o700)
        secret = secrets.token_urlsafe(48)
        terminal["private_text"](credential, secret)
        io["fsync_path"](root.parent)
        options = ["--cipher", "aes"] if backend == "luks1" else []
        size = [] if backend == "gocryptfs" else ["--size=128MiB"]
        if not command("create", "--method", "luks2" if backend == "luks" else backend, *options, source, *size):
            return report
        io["fsync_path"](root)
    else:
        if json.loads((root / "ready.json").read_bytes())["sha256"] != expected:
            raise ValueError("original acknowledgement changed")
        secret = credential.read_text()
    if os.path.ismount(mount) or mount.is_symlink() or source.is_symlink():
        raise ValueError("fixture path was replaced or already mounted")
    if not command("mount", "--method", "luks2" if backend == "luks" else backend, source, mount) or not os.path.ismount(mount):
        return report
    report["mounted"] = True
    if phase == "prepare":
        report.update(arm(root, identifier))
    else:
        try:
            report["raw_database"] = io["preserve_database"](mount, root / "pre-replay")
            report["readback"] = io["application_recovery"](mount, expected)
        finally:
            report["closed"] = command("unmount" if backend == "gocryptfs" else "close", source) and not os.path.ismount(mount)
    return report


if __name__ == "__main__":
    os.umask(0o077)
    fixture = Path.cwd() / "power-fixture"
    if sys.argv[1] == "writer":
        workload(fixture, sys.argv[2])
    else:
        print(json.dumps(exercise(fixture, *sys.argv[1:])))
